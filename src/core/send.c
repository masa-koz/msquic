/*++

    Copyright (c) Microsoft Corporation.
    Licensed under the MIT License.

Abstract:

    Send management. The general architecture here is that anything that needs
    to be sent (data or control frames) is queued up by adding a flag to
    indicate that frame needs to be sent. There are connection-wide frames and
    stream specific frames. The Send module manages the connection-wide via the
    'SendFlags' variable. The stream specific flags are stored on the stream's
    'SendFlags' variable and the Send module maintains a list of streams that
    currently have frames that need to be sent.

    The framing and sending are done while processing the FLUSH_SEND operation.
    The operation triggers a call to QuicSendProcessFlushSendOperation which
    processes a maximum number of packets worth of data before returning out,
    so as to not starve other operations.

--*/

#include "precomp.h"
#ifdef QUIC_CLOG
#include "send.c.clog.h"
#endif

_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicSendInitialize(
    _Inout_ QUIC_SEND* Send,
    _In_ const QUIC_SETTINGS_INTERNAL* Settings
    )
{
    CxPlatListInitializeHead(&Send->SendStreams);
    Send->MaxData = Settings->ConnFlowControlWindow;
    Send->SkippedPacketNumber = UINT64_MAX;

    //
    // Randomize initial packet number between 0 and 256 for improved security.
    // This makes it harder for attackers to predict packet numbers.
    //
    uint8_t RandomValue = 0;
    CxPlatRandom(sizeof(RandomValue), &RandomValue);
    Send->NextPacketNumber = RandomValue;

    //
    // Randomly skip a packet number (from 0 to 256).
    //
    CxPlatRandom(sizeof(RandomValue), &RandomValue);
    Send->NextSkippedPacketNumber = Send->NextPacketNumber + RandomValue;
}

_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicSendUninitialize(
    _In_ QUIC_SEND* Send
    )
{
    Send->Uninitialized = TRUE;
    Send->DelayedAckTimerActive = FALSE;
    Send->SendFlags = 0;

    if (Send->InitialToken != NULL) {
        CXPLAT_FREE(Send->InitialToken, QUIC_POOL_INITIAL_TOKEN);
        Send->InitialToken = NULL;
    }

    //
    // Release all the stream refs.
    //
    CXPLAT_LIST_ENTRY* Entry = Send->SendStreams.Flink;
    while (Entry != &Send->SendStreams) {

        QUIC_STREAM* Stream =
            CXPLAT_CONTAINING_RECORD(Entry, QUIC_STREAM, SendLink);
        CXPLAT_DBG_ASSERT(Stream->SendFlags != 0);

        Entry = Entry->Flink;
        Stream->SendFlags = 0;
        Stream->SendLink.Flink = NULL;

        QuicStreamRelease(Stream, QUIC_STREAM_REF_SEND);
    }
}

_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicSendApplyNewSettings(
    _Inout_ QUIC_SEND* Send,
    _In_ const QUIC_SETTINGS_INTERNAL* Settings
    )
{
    Send->MaxData = Settings->ConnFlowControlWindow;
}

_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicSendReset(
    _In_ QUIC_SEND* Send
    )
{
    Send->SendFlags = 0;
    Send->LastFlushTime = 0;
    if (Send->DelayedAckTimerActive) {
        QuicConnTimerCancel(QuicSendGetConnection(Send), QUIC_CONN_TIMER_ACK_DELAY);
        Send->DelayedAckTimerActive = FALSE;
    }
    QuicConnTimerCancel(
        QuicSendGetConnection(Send),
        QUIC_CONN_TIMER_PACING);
}

_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
QuicSendCanSendFlagsNow(
    _In_ QUIC_SEND* Send
    )
{
    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);
    if (!QuicConnIsQMux(Connection)) {
        // NOLINTNEXTLINE(clang-analyzer-security.ArrayBound): False positive: embedded Send is valid.
        if (Connection->Crypto.TlsState.WriteKey < QUIC_PACKET_KEY_1_RTT) {
            if (Connection->Crypto.TlsState.WriteKeys[QUIC_PACKET_KEY_0_RTT] != NULL &&
                CxPlatListIsEmpty(&Send->SendStreams)) {
                return TRUE;
            }
            if ((!Connection->State.Started && QuicConnIsClient(Connection)) ||
                !(Send->SendFlags & QUIC_CONN_SEND_FLAG_ALLOWED_HANDSHAKE)) {
                return FALSE;
            }
        }
    }
    return TRUE;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
void
QuicSendQueueFlush(
    _In_ QUIC_SEND* Send,
    _In_ QUIC_SEND_FLUSH_REASON Reason
    )
{
    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);

    if (!Send->FlushOperationPending && QuicSendCanSendFlagsNow(Send)) {
        QUIC_OPERATION* Oper;
        if ((Oper = QuicConnAllocOperation(Connection, QUIC_OPER_TYPE_FLUSH_SEND)) != NULL) {
            Send->FlushOperationPending = TRUE;
            QuicTraceEvent(
                ConnQueueSendFlush,
                "[conn][%p] Queueing send flush, reason=%u",
                Connection,
                Reason);
            QuicConnQueueOper(Connection, Oper);
        }
    }
}

_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicSendQueueFlushForStream(
    _In_ QUIC_SEND* Send,
    _In_ QUIC_STREAM* Stream,
    _In_ BOOLEAN DelaySend
    )
{
    if (Stream->SendLink.Flink == NULL) {
        //
        // Not previously queued, so add the stream to the end of the queue.
        //
        CXPLAT_LIST_ENTRY* Entry = Send->SendStreams.Blink;
        while (Entry != &Send->SendStreams) {
            //
            // Search back to front for the right place (based on priority) to
            // insert the stream.
            //
            if (Stream->SendPriority <=
                CXPLAT_CONTAINING_RECORD(Entry, QUIC_STREAM, SendLink)->SendPriority) {
                break;
            }
            Entry = Entry->Blink;
        }
        CxPlatListInsertHead(Entry, &Stream->SendLink); // Insert after current Entry
        QuicStreamAddRef(Stream, QUIC_STREAM_REF_SEND);
    }

    //
    // TODO - If send was delayed by the app, under what conditions should we
    // ignore that signal and queue anyways?
    //

    if (DelaySend) {
        Stream->Flags.SendDelayed = TRUE;

    } else if (Stream->Connection->State.Started) {
        //
        // Schedule the flush even if we didn't just queue the stream,
        // because it may have been previously blocked.
        //
        Stream->Flags.SendDelayed = FALSE;
        QuicSendQueueFlush(Send, REASON_STREAM_FLAGS);
    }
}

_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicSendUpdateStreamPriority(
    _In_ QUIC_SEND* Send,
    _In_ QUIC_STREAM* Stream
    )
{
    CXPLAT_DBG_ASSERT(Stream->SendLink.Flink != NULL);
    CxPlatListEntryRemove(&Stream->SendLink);

    CXPLAT_LIST_ENTRY* Entry = Send->SendStreams.Blink;
    while (Entry != &Send->SendStreams) {
        //
        // Search back to front for the right place (based on priority) to
        // insert the stream.
        //
        if (Stream->SendPriority <=
            CXPLAT_CONTAINING_RECORD(Entry, QUIC_STREAM, SendLink)->SendPriority) {
            break;
        }
        Entry = Entry->Blink;
    }
    CxPlatListInsertHead(Entry, &Stream->SendLink); // Insert after current Entry
}

//
// Returns TRUE if any packet space on any path id has ack-eliciting packets
// that still need to be acknowledged.
//
_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
QuicSendHasAckElicitingPacketsToAcknowledge(
    _In_ QUIC_CONNECTION* Connection
    )
{
    BOOLEAN HasAckElicitingPacketsToAcknowledge = FALSE;
    QUIC_PATHID* PathIDs[QUIC_ACTIVE_PATH_ID_LIMIT];
    uint8_t PathIDCount = QUIC_ACTIVE_PATH_ID_LIMIT;
    QuicPathIDSetGetPathIDs(&Connection->PathIDs, PathIDs, &PathIDCount);

    for (uint8_t i = 0; i < PathIDCount; i++) {
        if (!HasAckElicitingPacketsToAcknowledge) {
            for (uint32_t j = 0; j < QUIC_ENCRYPT_LEVEL_COUNT; ++j) {
                if (PathIDs[i]->Packets[j] != NULL &&
                    PathIDs[i]->Packets[j]->AckTracker.AckElicitingPacketsToAcknowledge) {
                    HasAckElicitingPacketsToAcknowledge = TRUE;
                    break;
                }
            }
        }
        QuicPathIDRelease(PathIDs[i], QUIC_PATHID_REF_LOOKUP);
    }

    return HasAckElicitingPacketsToAcknowledge;
}

//
// Writes ACK frames for every eligible path id into the packet builder. Sets
// *WroteFrames to TRUE when at least one ACK frame was written. When
// StopOnRoomFailure is TRUE, iteration halts and TRUE is returned as soon as
// an encode fails for lack of room; otherwise it always returns FALSE.
//
_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
QuicSendWritePathAckFrames(
    _In_ QUIC_CONNECTION* Connection,
    _Inout_ QUIC_PACKET_BUILDER* Builder,
    _In_ BOOLEAN StopOnRoomFailure,
    _Out_ BOOLEAN* WroteFrames
    )
{
    *WroteFrames = FALSE;

    uint8_t ZeroRttPacketType =
        Connection->Stats.QuicVersion == QUIC_VERSION_2 ?
            QUIC_0_RTT_PROTECTED_V2 : QUIC_0_RTT_PROTECTED_V1;
    if (Builder->PacketType == ZeroRttPacketType) {
        return FALSE;
    }

    //
    // Over the path ID set, not Connection->Paths, so that this agrees with
    // QuicSendHasAckElicitingPacketsToAcknowledge about which path IDs the
    // connection's ACK state covers. That one walks the set; this walked the
    // array, and a path ID can be in the set with no QUIC_PATH to be found
    // through -- QuicPathRemove shifts the array down and decrements
    // PathsCount, and PathID->Path is never cleared, which is #115.
    //
    // QuicPathIDReplaceRetiredCids leaves exactly that, for an unbounded time:
    // a non-active path whose destination CID was retired with no unused one to
    // replace it goes away while its path ID stays, not abandoned, keeping its
    // packet number spaces. Its received packets then had nothing able to
    // acknowledge them. The invalid-path removal after a failed route
    // resolution leaves the same.
    //
    // A PATH_ACK frame names the path ID it acknowledges, so RFC 10069
    // section 3.4 lets it go out on whichever path this builder is targeting. That is what makes reaching a path-less path
    // ID possible at all, and it is the same reason
    // QuicPathIDSetWritePathAbandonFrame walks the set.
    //
    QUIC_PATHID* PathIDs[QUIC_ACTIVE_PATH_ID_LIMIT];
    uint8_t PathIDCount = QUIC_ACTIVE_PATH_ID_LIMIT;
    QuicPathIDSetGetPathIDs(&Connection->PathIDs, PathIDs, &PathIDCount);

    //
    // The active path's ACKs first, as they were when this walked
    // Connection->Paths from index zero: the enumeration order of the path ID
    // set is arbitrary, and under room pressure the path the packet is going
    // out on is the one whose ACKs are worth the space.
    //
    QUIC_PATHID* ActivePathID = Connection->Paths.Paths[0].PathID;
    for (uint8_t i = 1; i < PathIDCount; ++i) {
        if (PathIDs[i] == ActivePathID) {
            QUIC_PATHID* Swap = PathIDs[0];
            PathIDs[0] = PathIDs[i];
            PathIDs[i] = Swap;
            break;
        }
    }

    BOOLEAN RanOutOfRoom = FALSE;
    for (uint8_t i = 0; i < PathIDCount; ++i) {
        //
        // Every path ID is released, including after room runs out, because
        // QuicPathIDSetGetPathIDs took a reference on each.
        //
        if (!RanOutOfRoom &&
            (Connection->State.MultipathNegotiated || PathIDs[i] == ActivePathID)) {
            //
            // Without multipath a plain ACK frame carries no path ID, so two of
            // them in one packet would be two claims about one number space.
            // Only the active path's are written, as before.
            //
            QUIC_PACKET_SPACE* Packets = PathIDs[i]->Packets[Builder->EncryptLevel];
            if (Packets != NULL && QuicAckTrackerHasPacketsToAck(&Packets->AckTracker)) {
                if (QuicAckTrackerAckFrameEncode(&Packets->AckTracker, Builder)) {
                    *WroteFrames = TRUE;
                } else if (StopOnRoomFailure) {
                    RanOutOfRoom = TRUE;
                }
            }
        }
        QuicPathIDRelease(PathIDs[i], QUIC_PATHID_REF_LOOKUP);
    }

    return RanOutOfRoom;
}

#if DEBUG
_IRQL_requires_max_(DISPATCH_LEVEL)
void
QuicSendValidate(
    _In_ QUIC_SEND* Send
    )
{
    if (Send->Uninitialized) {
        return;
    }

    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);

    BOOLEAN HasAckElicitingPacketsToAcknowledge =
        QuicSendHasAckElicitingPacketsToAcknowledge(Connection);

    if (Send->SendFlags & QUIC_CONN_SEND_FLAG_ACK) {
        CXPLAT_DBG_ASSERT(!Send->DelayedAckTimerActive);
        CXPLAT_DBG_ASSERT(HasAckElicitingPacketsToAcknowledge);
    } else if (Send->DelayedAckTimerActive) {
        CXPLAT_DBG_ASSERT(HasAckElicitingPacketsToAcknowledge);
    } else if (!Connection->State.ClosedLocally && !Connection->State.ClosedRemotely) {
        CXPLAT_DBG_ASSERT(!HasAckElicitingPacketsToAcknowledge);
    }
}
#else
#define QuicSendValidate(Send)
#endif

_IRQL_requires_max_(DISPATCH_LEVEL)
void
QuicSendClear(
    _In_ QUIC_SEND* Send
    )
{
    //
    // Remove all flags for things we aren't allowed to send once the connection
    // has been closed.
    //
    Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_CONN_CLOSED_MASK;

    //
    // Remove any queued up streams.
    //
    while (!CxPlatListIsEmpty(&Send->SendStreams)) {

        QUIC_STREAM* Stream =
            CXPLAT_CONTAINING_RECORD(
                CxPlatListRemoveHead(&Send->SendStreams), QUIC_STREAM, SendLink);

        CXPLAT_DBG_ASSERT(Stream->SendFlags != 0);
        Stream->SendFlags = 0;
        Stream->SendLink.Flink = NULL;

        QuicStreamRelease(Stream, QUIC_STREAM_REF_SEND);
    }
}

_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
QuicSendSetSendFlag(
    _In_ QUIC_SEND* Send,
    _In_ uint64_t SendFlags
    )
{
    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);

    const BOOLEAN IsCloseFrame =
        !!(SendFlags & (QUIC_CONN_SEND_FLAG_CONNECTION_CLOSE | QUIC_CONN_SEND_FLAG_APPLICATION_CLOSE));

    const BOOLEAN CanSetFlag =
        (!QuicConnIsQMux(Connection) && (!QuicConnIsClosed(Connection) || (!Connection->State.ClosedSilently && IsCloseFrame))) ||
        (QuicConnIsQMux(Connection) && (QuicConnGetQMux(Connection)->TlsState.HandshakeComplete || QuicConnGetQMux(Connection)->PermitEarlyData));

    if (SendFlags & QUIC_CONN_SEND_FLAG_ACK && Send->DelayedAckTimerActive) {
        QuicConnTimerCancel(Connection, QUIC_CONN_TIMER_ACK_DELAY);
        Send->DelayedAckTimerActive = FALSE;
    }

    if (CanSetFlag && (Send->SendFlags & SendFlags) != SendFlags) {
        //
        // A new trace id rather than a widened ScheduleSendFlags: the sidecar
        // holds a trace's encoding for the life of that id, so changing %x to
        // %llx has to be a different trace.
        //
        QuicTraceLogConnVerbose(
            ScheduleSendFlags64,
            Connection,
            "Adding send flags 0x%llx (prev: 0x%llx, new: 0x%llx)",
            SendFlags,
            Send->SendFlags,
            Send->SendFlags | SendFlags);
        Send->SendFlags |= SendFlags;
        QuicSendQueueFlush(Send, REASON_CONNECTION_FLAGS);
    }

    if (IsCloseFrame) {
        Connection->LastCloseResponseTimeUs = CxPlatTimeUs64();
        QuicSendClear(Send);
    }

    QuicSendValidate(Send);

    return CanSetFlag;
}

_IRQL_requires_max_(DISPATCH_LEVEL)
void
QuicSendClearSendFlag(
    _In_ QUIC_SEND* Send,
    _In_ uint64_t SendFlags
    )
{
    if (Send->SendFlags & SendFlags) {
        //
        // A new id for the widened value, as with ScheduleSendFlags64 above.
        //
        QuicTraceLogConnVerbose(
            RemoveSendFlagsMsg64,
            QuicSendGetConnection(Send),
            "Removing flags %llx",
            (SendFlags & Send->SendFlags));
        Send->SendFlags &= ~SendFlags;
    }

    QuicSendValidate(Send);
}

_IRQL_requires_max_(DISPATCH_LEVEL)
void
QuicSendUpdateAckState(
    _In_ QUIC_SEND* Send
    )
{
    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);

    BOOLEAN HasAckElicitingPacketsToAcknowledge =
        QuicSendHasAckElicitingPacketsToAcknowledge(Connection);

    if (!HasAckElicitingPacketsToAcknowledge) {
        if (Send->SendFlags & QUIC_CONN_SEND_FLAG_ACK) {
            CXPLAT_DBG_ASSERT(!Send->DelayedAckTimerActive);
            Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_ACK;
        } else if (Send->DelayedAckTimerActive) {
            QuicConnTimerCancel(Connection, QUIC_CONN_TIMER_ACK_DELAY);
            Send->DelayedAckTimerActive = FALSE;
        }
    }

    QuicSendValidate(Send);
}

_IRQL_requires_max_(PASSIVE_LEVEL)
BOOLEAN
QuicSendSetStreamSendFlag(
    _In_ QUIC_SEND* Send,
    _In_ QUIC_STREAM* Stream,
    _In_ uint32_t SendFlags,
    _In_ BOOLEAN DelaySend
    )
{
    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);
    if (QuicConnIsClosed(Connection)) {
        //
        // Ignore all frames if the connection is closed.
        //
        return FALSE;
    }

    //
    // Remove any flags being queued based on the current state.
    //
    if (Stream->Flags.LocalCloseAcked) {
        SendFlags &=
            ~(QUIC_STREAM_SEND_FLAG_SEND_ABORT |
              QUIC_STREAM_SEND_FLAG_RELIABLE_ABORT |
              QUIC_STREAM_SEND_FLAG_DATA_BLOCKED |
              QUIC_STREAM_SEND_FLAG_DATA |
              QUIC_STREAM_SEND_FLAG_OPEN |
              QUIC_STREAM_SEND_FLAG_FIN);
    } else if (Stream->Flags.LocalCloseReset) {
        SendFlags &=
            ~(QUIC_STREAM_SEND_FLAG_DATA_BLOCKED |
              QUIC_STREAM_SEND_FLAG_DATA |
              QUIC_STREAM_SEND_FLAG_OPEN |
              QUIC_STREAM_SEND_FLAG_FIN);
    }
    if (Stream->Flags.RemoteCloseAcked) {
        SendFlags &= ~(QUIC_STREAM_SEND_FLAG_RECV_ABORT | QUIC_STREAM_SEND_FLAG_MAX_DATA);
    } else if (Stream->Flags.RemoteCloseFin || Stream->Flags.RemoteCloseReset) {
        SendFlags &= ~QUIC_STREAM_SEND_FLAG_MAX_DATA;
    }

    if ((Stream->SendFlags | SendFlags) != Stream->SendFlags ||
        (Stream->Flags.SendDelayed && (SendFlags & QUIC_STREAM_SEND_FLAG_DATA))) {

        QuicTraceLogStreamVerbose(
            SetSendFlag,
            Stream,
            "Setting flags 0x%x (existing flags: 0x%x)",
            (SendFlags & (uint32_t)(~Stream->SendFlags)),
            Stream->SendFlags);

        if (Stream->Flags.Started) {
            //
            // Since this is new data for a started stream, we need to queue
            // up the send to flush the stream data.
            //
            QuicSendQueueFlushForStream(Send, Stream, DelaySend);
        }
        Stream->SendFlags |= SendFlags;
    }

    return SendFlags != 0;
}

_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicSendClearStreamSendFlag(
    _In_ QUIC_SEND* Send,
    _In_ QUIC_STREAM* Stream,
    _In_ uint32_t SendFlags
    )
{
    UNREFERENCED_PARAMETER(Send);

    if (Stream->SendFlags & SendFlags) {

        QuicTraceLogStreamVerbose(
            ClearSendFlags,
            Stream,
            "Removing flags %x",
            (SendFlags & Stream->SendFlags));

        //
        // Remove the flags since they are present.
        //
        Stream->SendFlags &= ~SendFlags;

        if (Stream->SendFlags == 0 && Stream->SendLink.Flink != NULL) {
            //
            // Since there are no flags left, remove the stream from the queue.
            //
            CxPlatListEntryRemove(&Stream->SendLink);
            Stream->SendLink.Flink = NULL;
            QuicStreamRelease(Stream, QUIC_STREAM_REF_SEND);
        }
    }
}

//
// Whether any path is still waiting to have its status announced. The writers
// below send one path per packet and leave the flag up so a later packet can
// carry the next one, so the flag has to be cleared as soon as none is left --
// otherwise the next flush builds a packet for a flag it then finds nothing to
// write for, and QuicSendWriteFrames trips its "framed nothing" assert.
//
//
// Whether this path has a status the peer can be told about.
//
// The frames name a path ID, so a path that has none has nothing to announce
// -- QuicConnAssignPathIDs leaves a path waiting for one on purpose, and
// QuicPathRemove can take one away after SendStatus was raised. Reading
// PathID->ID through that NULL is #215, and the sibling in
// QuicConnChoosePath was #213.
//
// Asked in one place because the writers and the pending test below have to
// agree: a path the writers skip but the test counts keeps the connection
// flag up for a frame that never gets written, which is the "framed nothing"
// assert this file already carries a comment about.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
static
BOOLEAN
QuicSendPathHasStatusToSend(
    _In_ const QUIC_PATH* Path,
    _In_ BOOLEAN Active
    )
{
    return
        Path->SendStatus &&
        Path->PathID != NULL &&
        (Path->IsActive != FALSE) == (Active != FALSE);
}

_IRQL_requires_max_(PASSIVE_LEVEL)
static
BOOLEAN
QuicSendPathStatusPending(
    _In_ const QUIC_CONNECTION* Connection,
    _In_ BOOLEAN Active
    )
{
    for (uint8_t i = 0; i < Connection->Paths.Count; ++i) {
        if (QuicSendPathHasStatusToSend(&Connection->Paths.Paths[i], Active)) {
            return TRUE;
        }
    }
    return FALSE;
}

//
// Whether any path is still waiting for its stateless punch request. Needed
// for the same reason QuicSendPathStatusPending is: the writer sends one
// request per packet and leaves the flag up for the next one, so the flag has
// to come down as soon as nothing is left or the next flush builds a packet it
// then finds nothing to write for.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
static
BOOLEAN
QuicSendStatelessPunchPending(
    _In_ const QUIC_CONNECTION* Connection
    )
{
    for (uint8_t i = 0; i < Connection->Paths.Count; ++i) {
        if (Connection->Paths.Paths[i].SendStatelessPunch) {
            return TRUE;
        }
    }
    return FALSE;
}

//
// Whether any path ID still has a PATH_CIDS_BLOCKED to send. Needed for the
// same reason the two above are, with one addition: a blocked path ID can be
// freed while its frame is still queued -- abandoned by the validation timer,
// say -- and then nothing would ever take the connection flag down, so every
// later flush would build a packet for a frame that no longer has a subject.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
static
BOOLEAN
QuicSendPathCidsBlockedPending(
    _In_ QUIC_CONNECTION* Connection
    )
{
    BOOLEAN Pending = FALSE;
    QUIC_PATHID* PathIDs[QUIC_ACTIVE_PATH_ID_LIMIT];
    uint8_t PathIDCount = QUIC_ACTIVE_PATH_ID_LIMIT;
    QuicPathIDSetGetPathIDs(&Connection->PathIDs, PathIDs, &PathIDCount);
    for (uint8_t i = 0; i < PathIDCount; ++i) {
        if (QuicPathIDHasCidsBlockedToSend(PathIDs[i])) {
            Pending = TRUE;
        }
        QuicPathIDRelease(PathIDs[i], QUIC_PATHID_REF_LOOKUP);
    }
    return Pending;
}

_IRQL_requires_max_(PASSIVE_LEVEL)
BOOLEAN
QuicSendWriteFrames(
    _In_ QUIC_SEND* Send,
    _Inout_ QUIC_PACKET_BUILDER* Builder
    )
{
    CXPLAT_DBG_ASSERT(Builder->Metadata->FrameCount < QUIC_MAX_FRAMES_PER_PACKET);

    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);
    uint16_t AvailableBufferLength =
        (uint16_t)Builder->Datagram->Length - Builder->EncryptionOverhead;
    uint8_t PrevFrameCount = Builder->Metadata->FrameCount;
    BOOLEAN RanOutOfRoom = FALSE;

    //
    // QMux connections run over TCP and have no PathID, and therefore no
    // congestion control of their own, so they are never CC blocked.
    //
    BOOLEAN IsCongestionControlBlocked =
        !QuicConnIsQMux(Connection) && !QuicPacketBuilderHasAllowance(Builder);

    BOOLEAN Is1RttEncryptionLevel =
        Builder->Metadata->Flags.KeyType == QUIC_PACKET_KEY_1_RTT ||
        Builder->Metadata->Flags.KeyType == QUIC_PACKET_KEY_0_RTT;

    //
    // Now fill the packet with available frames, in priority order, until we
    // run out of space. The order below was generally chosen based on the
    // perceived importance of each type of frame. ACKs are the most important
    // frame, followed by connection close and then the rest of the connection
    // specific frames.
    //

    if (!QuicConnIsQMux(Connection)) {
        BOOLEAN WroteAckFrames;
        if (QuicSendWritePathAckFrames(Connection, Builder, TRUE, &WroteAckFrames)) {
            RanOutOfRoom = TRUE;
            goto Exit;
        }
    }

    if (QuicConnIsQMux(Connection) &&
        Send->SendFlags & QUIC_CONN_SEND_FLAG_QX_TRANSPORT_PARAMETERS
    ) {
        QUIC_TRANSPORT_PARAMETERS LocalTP = { 0 };
        QUIC_STATUS Status = QuicConnGenerateLocalTransportParameters(Connection, &LocalTP);
        if (QUIC_FAILED(Status)) {
            goto Exit;
        }
        QX_TRANSPORT_PARAMETERS_EX Frame = { 0 };
        Frame.TP = QuicCryptoTlsEncodeTransportParameters(
            Connection,
            QuicConnIsServer(Connection),
            &LocalTP,
            NULL,
            (uint32_t *)&Frame.Length);
        if (Frame.TP == NULL) {
            // XXX - This is a failure case that we should handle better.
            QuicCryptoTlsCleanupTransportParameters(&LocalTP);
            goto Exit;
        }
        if (QxTransportParametersFrameEncode(
                &Frame,
                &Builder->DatagramLength,
                AvailableBufferLength,
                Builder->Datagram->Buffer)) {
            if (QuicPacketBuilderAddFrame(Builder, QX_FRAME_TRANSPORT_PARAMETERS, FALSE)) {
                CXPLAT_FREE(Frame.TP, QUIC_POOL_TLS_TRANSPARAMS);
                QuicCryptoTlsCleanupTransportParameters(&LocalTP);
                return TRUE;
            }
            Connection->State.LocalTPSent = TRUE;
            Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_QX_TRANSPORT_PARAMETERS;
        } else {
            RanOutOfRoom = TRUE;
        }
        CXPLAT_FREE(Frame.TP, QUIC_POOL_TLS_TRANSPARAMS);
        QuicCryptoTlsCleanupTransportParameters(&LocalTP);
    }

    if (QuicConnIsQMux(Connection) &&
        Send->SendFlags & QUIC_CONN_SEND_FLAG_QX_PING
    ) {
        QUIC_QMUX* QMux = QuicConnGetQMux(Connection);
        QX_PING_EX Frame = { QMux->NextPingSequenceNumber++, FALSE };
        if (QxPingFrameEncode(
                &Frame,
                &Builder->DatagramLength,
                AvailableBufferLength,
                Builder->Datagram->Buffer)) {
            if (QuicPacketBuilderAddFrame(Builder, QX_FRAME_PING, FALSE)) {
                return TRUE;
            }
            Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_QX_PING;
        } else {
            RanOutOfRoom = TRUE;
        }
    }

    if (QuicConnIsQMux(Connection) &&
        Send->SendFlags & QUIC_CONN_SEND_FLAG_QX_PING_RESPONSE
    ) {
        QUIC_QMUX* QMux = QuicConnGetQMux(Connection);
        QX_PING_EX Frame = { QMux->RecvPingSequenceNumber, TRUE };
        if (QxPingFrameEncode(
                &Frame,
                &Builder->DatagramLength,
                AvailableBufferLength,
                Builder->Datagram->Buffer)) {
            if (QuicPacketBuilderAddFrame(Builder, QX_FRAME_PING_1, FALSE)) {
                return TRUE;
            }
            Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_QX_PING_RESPONSE;
        } else {
            RanOutOfRoom = TRUE;
        }
    }

    if (!QuicConnIsQMux(Connection) &&
        !IsCongestionControlBlocked &&
        Send->SendFlags & QUIC_CONN_SEND_FLAG_CRYPTO) {
        if (QuicCryptoWriteFrames(&Connection->Crypto, Builder)) {
            if (Builder->Metadata->FrameCount == QUIC_MAX_FRAMES_PER_PACKET) {
                return TRUE;
            }
        } else {
            RanOutOfRoom = TRUE;
        }
    }

    if ((Send->SendFlags & (QUIC_CONN_SEND_FLAG_CONNECTION_CLOSE | QUIC_CONN_SEND_FLAG_APPLICATION_CLOSE))) {
        BOOLEAN IsApplicationClose =
            !!(Send->SendFlags & QUIC_CONN_SEND_FLAG_APPLICATION_CLOSE);
        if (Connection->State.ClosedRemotely) {
            //
            // Application closed should only be the origination of the
            // connection close. If we're closed remotely already, we should
            // just acknowledge the close with a connection close frame.
            //
            IsApplicationClose = FALSE;
        }

        QUIC_VAR_INT CloseErrorCode = Connection->CloseErrorCode;
        char* CloseReasonPhrase = Connection->CloseReasonPhrase;

        if (!QuicConnIsQMux(Connection) && IsApplicationClose && ! Is1RttEncryptionLevel) {
            //
            // A CONNECTION_CLOSE of type 0x1d MUST be replaced by a CONNECTION_CLOSE of
            // type 0x1c when sending the frame in Initial or Handshake packets. Otherwise,
            // information about the application state might be revealed. Endpoints MUST
            // clear the value of the Reason Phrase field and SHOULD use the APPLICATION_ERROR
            // code when converting to a CONNECTION_CLOSE of type 0x1c.
            //
            CloseErrorCode = QUIC_ERROR_APPLICATION_ERROR;
            CloseReasonPhrase = NULL;
            IsApplicationClose = FALSE;
        }

        QUIC_CONNECTION_CLOSE_EX Frame = {
            IsApplicationClose,
            CloseErrorCode,
            0, // TODO - Set the FrameType field.
            CloseReasonPhrase == NULL ? 0 : strlen(CloseReasonPhrase),
            CloseReasonPhrase
        };

        if (QuicConnCloseFrameEncode(
                &Frame,
                &Builder->DatagramLength,
                AvailableBufferLength,
                Builder->Datagram->Buffer)) {

            Builder->WrittenConnectionCloseFrame = TRUE;

            //
            // We potentially send the close frame on multiple protection
            // levels, in increasing encryption order, so clear the flag only
            // once we send on the current protection level. CONNECTION_CLOSE
            // is not allowed in 0-RTT packets (RFC 9000 Section 12.5), so when
            // WriteKey is 0-RTT, the frame just got written at Initial and
            // that is the only level it can ever go out at.
            //
            if (QuicConnIsQMux(Connection) || 
                Connection->Crypto.TlsState.WriteKey == QUIC_PACKET_KEY_0_RTT ||
                Builder->Key->Type == Connection->Crypto.TlsState.WriteKey) {
                CXPLAT_DBG_ASSERT(
                   QuicConnIsQMux(Connection) || 
                   Connection->Crypto.TlsState.WriteKey != QUIC_PACKET_KEY_0_RTT ||
                   Builder->Key->Type == QUIC_PACKET_KEY_INITIAL);
                Send->SendFlags &= ~(QUIC_CONN_SEND_FLAG_CONNECTION_CLOSE | QUIC_CONN_SEND_FLAG_APPLICATION_CLOSE);
            }

            (void)QuicPacketBuilderAddFrame(
                Builder, IsApplicationClose ? QUIC_FRAME_CONNECTION_CLOSE_1 : QUIC_FRAME_CONNECTION_CLOSE, FALSE);
        } else {
            return FALSE; // Ran out of room.
        }

        return TRUE;
    }

    if (!QuicConnIsQMux(Connection) && IsCongestionControlBlocked) {
        //
        // Everything below this is not allowed to be sent while CC blocked.
        //
        RanOutOfRoom = TRUE;
        goto Exit;
    }

    //
    // PATH_RESPONSE frames are not written here. A response must go out on the
    // same path its PATH_CHALLENGE arrived on, which is generally not the path
    // this builder is targeting, so they are sent separately, per-path, by
    // `QuicSendPathResponses` (invoked from `QuicSendFlush`).
    //

    //
    // Over the path ID set, not Connection->Paths. A path ID with no QUIC_PATH
    // bound is absent from that array, and it is the one that has to be able to
    // answer an abandon -- see SendAbandon in pathid.h.
    //
    if (Send->SendFlags & QUIC_CONN_SEND_FLAG_PATH_ABANDON) {
        BOOLEAN HasMoreToSend = FALSE;
        BOOLEAN MaxFrameLimitHit = FALSE;
        if (!QuicPathIDSetWritePathAbandonFrame(
                &Connection->PathIDs,
                Builder,
                AvailableBufferLength,
                &HasMoreToSend,
                &MaxFrameLimitHit)) {
            RanOutOfRoom = TRUE;
        }

        if (!HasMoreToSend) {
            Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_PATH_ABANDON;
        }

        if (MaxFrameLimitHit) {
            return TRUE;
        }
    }

    if (Send->SendFlags & QUIC_CONN_SEND_FLAG_PATH_BACKUP) {

        for (uint8_t i = 0; i < Connection->Paths.Count; ++i) {
            QUIC_PATH* TempPath = &Connection->Paths.Paths[i];
            if (!QuicSendPathHasStatusToSend(TempPath, FALSE)) {
                continue;
            }

            QUIC_PATH_BACKUP_EX Frame = { TempPath->PathID->ID, TempPath->PathID->StatusSendSeq++ };

            if (QuicPathBackupFrameEncode(
                    &Frame,
                    &Builder->DatagramLength,
                    AvailableBufferLength,
                    Builder->Datagram->Buffer)) {

                TempPath->SendStatus = FALSE;
                Builder->Metadata->Frames[Builder->Metadata->FrameCount].PATH_BACKUP.PathID =
                    (uint32_t)Frame.PathID;
                Builder->Metadata->Frames[Builder->Metadata->FrameCount].PATH_BACKUP.Sequence =
                    (uint32_t)Frame.StatusSequenceNumber;
                if (QuicPacketBuilderAddFrame(Builder, QUIC_FRAME_PATH_BACKUP, TRUE)) {
                    break;
                }
            } else {
                RanOutOfRoom = TRUE;
                break;
            }
        }

        if (!QuicSendPathStatusPending(Connection, FALSE)) {
            Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_PATH_BACKUP;
        }

        if (Builder->Metadata->FrameCount == QUIC_MAX_FRAMES_PER_PACKET) {
            return TRUE;
        }
    }

    if (Send->SendFlags & QUIC_CONN_SEND_FLAG_PATH_AVAILABLE) {

        for (uint8_t i = 0; i < Connection->Paths.Count; ++i) {
            QUIC_PATH* TempPath = &Connection->Paths.Paths[i];
            if (!QuicSendPathHasStatusToSend(TempPath, TRUE)) {
                continue;
            }

            QUIC_PATH_AVAILABLE_EX Frame = { TempPath->PathID->ID, TempPath->PathID->StatusSendSeq++ };

            if (QuicPathAvailableFrameEncode(
                    &Frame,
                    &Builder->DatagramLength,
                    AvailableBufferLength,
                    Builder->Datagram->Buffer)) {

                TempPath->SendStatus = FALSE;
                Builder->Metadata->Frames[Builder->Metadata->FrameCount].PATH_AVAILABLE.PathID =
                    (uint32_t)Frame.PathID;
                Builder->Metadata->Frames[Builder->Metadata->FrameCount].PATH_AVAILABLE.Sequence =
                    (uint32_t)Frame.StatusSequenceNumber;
                if (QuicPacketBuilderAddFrame(Builder, QUIC_FRAME_PATH_AVAILABLE, TRUE)) {
                    break;
                }
            } else {
                RanOutOfRoom = TRUE;
                break;
            }
        }

        if (!QuicSendPathStatusPending(Connection, TRUE)) {
            Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_PATH_AVAILABLE;
        }

        if (Builder->Metadata->FrameCount == QUIC_MAX_FRAMES_PER_PACKET) {
            return TRUE;
        }
    }

    if (QuicConnIsQMux(Connection) || Is1RttEncryptionLevel) {
        if (!QuicConnIsQMux(Connection) &&
            Builder->Metadata->Flags.KeyType == QUIC_PACKET_KEY_1_RTT &&
            (Send->SendFlags & QUIC_CONN_SEND_FLAG_HANDSHAKE_DONE)) {

            if (Builder->DatagramLength < AvailableBufferLength) {
                Builder->Datagram->Buffer[Builder->DatagramLength++] = QUIC_FRAME_HANDSHAKE_DONE;
                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_HANDSHAKE_DONE;
                Builder->MinimumDatagramLength = (uint16_t)Builder->Datagram->Length;
                if (QuicPacketBuilderAddFrame(Builder, QUIC_FRAME_HANDSHAKE_DONE, TRUE)) {
                    return TRUE;
                }
            } else {
                RanOutOfRoom = TRUE;
            }
        }

        if (!QuicConnIsQMux(Connection) &&
            (Send->SendFlags & QUIC_CONN_SEND_FLAG_ALTERNATIVE_ADDRESS)) {

            //
            // One frame carrying the server's whole advertised set, per
            // draft-munizaga-quic-alternative-server-address. Unlike
            // ADD_ADDRESS below there is nothing per-address to track: a newer
            // frame replaces the older set outright, so the only thing that
            // can be stale is the frame itself.
            //
            QUIC_ALTERNATIVE_ADDRESS_EX Frame;
            CxPlatZeroMemory(&Frame, sizeof(Frame));

            for (CXPLAT_LIST_ENTRY* Entry = Connection->BoundAddresses.Flink;
                    Entry != &Connection->BoundAddresses;
                    Entry = Entry->Flink) {
                QUIC_BOUND_ADDRESS_LIST_ENTRY* Bound =
                    CXPLAT_CONTAINING_RECORD(
                        Entry,
                        QUIC_BOUND_ADDRESS_LIST_ENTRY,
                        Link);

                //
                // An address on its way out is not advertised, which is how a
                // withdrawal happens here: it simply stops appearing.
                //
                if (Bound->Removing || !Bound->ObservedAddressSet) {
                    continue;
                }
                if (IS_LOOPBACK(Bound->ObservedAddress)) {
                    continue;
                }
                if (Frame.AddressCount == QUIC_MAX_ALTERNATIVE_ADDRESSES) {
                    //
                    // Traced, because the truncation is silent otherwise and
                    // which addresses survive it depends on list order: a
                    // connection may hold far more bound addresses than one
                    // frame advertises, and the ones past the cap are simply
                    // never offered to the peer.
                    //
                    QuicTraceLogConnWarning(
                        AlternativeAddressTruncated,
                        Connection,
                        "ALTERNATIVE_ADDRESS truncated the advertised set at %u",
                        QUIC_MAX_ALTERNATIVE_ADDRESSES);
                    break;
                }

                //
                // A backup with a priority hint of zero unless the
                // application has said otherwise. The server is offering
                // places the client could go, not claiming any of them beats
                // the path in use -- and the draft makes the hints advisory,
                // with the client deciding what to probe. Asserting a
                // preference the application has not expressed is not the
                // writer's call, which is why the flag exists and why it is
                // off by default.
                //
                Frame.Addresses[Frame.AddressCount].Address = Bound->ObservedAddress;
                Frame.Addresses[Frame.AddressCount].PriorityHint = 0;
                Frame.Addresses[Frame.AddressCount].PreferredToCurrentPath =
                    Bound->PreferredToCurrentPath;
                Frame.AddressCount++;
            }

            //
            // Numbered at encode time, so a frame rebuilt after loss carries a
            // newer number than the one it replaces. The receiver keeps the
            // highest it has seen, and the content is the current set either
            // way, so a retransmission and a genuine change are the same thing
            // here -- which is what lets the loss handler simply re-arm the
            // flag without remembering what was in flight.
            //
            Frame.SequenceNumber = Connection->AltAddrNextSequenceNumber;

            if (QuicAlternativeAddressFrameEncode(
                    &Frame,
                    &Builder->DatagramLength,
                    AvailableBufferLength,
                    Builder->Datagram->Buffer)) {

                Connection->AltAddrNextSequenceNumber++;
                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_ALTERNATIVE_ADDRESS;
                Builder->Metadata->Frames[
                    Builder->Metadata->FrameCount].ALTERNATIVE_ADDRESS.Sequence =
                        Frame.SequenceNumber;
                if (QuicPacketBuilderAddFrame(
                        Builder, QUIC_FRAME_ALTERNATIVE_ADDRESS, TRUE)) {
                    return TRUE;
                }
            } else {
                RanOutOfRoom = TRUE;
            }

            if (Builder->Metadata->FrameCount == QUIC_MAX_FRAMES_PER_PACKET) {
                return TRUE;
            }
        }

        if (!QuicConnIsQMux(Connection) &&
            (Send->SendFlags & QUIC_CONN_SEND_FLAG_ADD_ADDRESS)) {

            CXPLAT_LIST_ENTRY* Entry;
            for (Entry = Connection->BoundAddresses.Flink;
                    Entry != &Connection->BoundAddresses;
                    Entry = Entry->Flink) {
                QUIC_BOUND_ADDRESS_LIST_ENTRY* Bound =
                    CXPLAT_CONTAINING_RECORD(
                        Entry,
                        QUIC_BOUND_ADDRESS_LIST_ENTRY,
                        Link);

                if (!Bound->SendAddAddress) {
                    continue;
                }
                CXPLAT_DBG_ASSERT(Bound->ObservedAddressSet);
                if (IS_LOOPBACK(Bound->ObservedAddress)) {
                    //
                    // Don't send ADD_ADDRESS frames for loopback addresses.
                    //
                    Bound->SendAddAddress = FALSE;
                    continue;
                }
                QUIC_ADD_ADDRESS_EX Frame = { 0 };
                Frame.SequenceNumber = Bound->SequenceNumber;
                Frame.Address = Bound->ObservedAddress;

                if (QuicAddAddressFrameEncode(
                        &Frame,
                        &Builder->DatagramLength,
                        AvailableBufferLength,
                        Builder->Datagram->Buffer)) {

                    Bound->SendAddAddress = FALSE;
                    Builder->Metadata->Frames[
                        Builder->Metadata->FrameCount].ADD_ADDRESS.Sequence =
                            Bound->SequenceNumber;
                    if (QuicPacketBuilderAddFrame(
                            Builder,
                            QuicAddrGetFamily(&Bound->ObservedAddress) == QUIC_ADDRESS_FAMILY_INET ?
                                QUIC_FRAME_ADD_ADDRESS_V4 : QUIC_FRAME_ADD_ADDRESS_V6,
                            TRUE)) {
                        return TRUE;
                    }
                } else {
                    RanOutOfRoom = TRUE;
                    break;
                }
            }

            if (Entry == &Connection->BoundAddresses) {
                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_ADD_ADDRESS;
            }

            if (Builder->Metadata->FrameCount == QUIC_MAX_FRAMES_PER_PACKET) {
                return TRUE;
            }
        }

        if (!QuicConnIsQMux(Connection) &&
            (Send->SendFlags & QUIC_CONN_SEND_FLAG_REMOVE_ADDRESS)) {

            CXPLAT_LIST_ENTRY* Entry;
            for (Entry = Connection->BoundAddresses.Flink;
                    Entry != &Connection->BoundAddresses;
                    Entry = Entry->Flink) {
                QUIC_BOUND_ADDRESS_LIST_ENTRY* Bound =
                    CXPLAT_CONTAINING_RECORD(
                        Entry,
                        QUIC_BOUND_ADDRESS_LIST_ENTRY,
                        Link);

                if (!Bound->SendRemoveAddress) {
                    continue;
                }
                CXPLAT_DBG_ASSERT(Bound->SequenceNumberValid);
                QUIC_REMOVE_ADDRESS_EX Frame = { 0 };
                Frame.SequenceNumber = Bound->SequenceNumber;

                if (QuicRemoveAddressFrameEncode(
                        &Frame,
                        &Builder->DatagramLength,
                        AvailableBufferLength,
                        Builder->Datagram->Buffer)) {

                    Bound->SendRemoveAddress = FALSE;
                    Builder->Metadata->Frames[
                        Builder->Metadata->FrameCount].REMOVE_ADDRESS.Sequence =
                            Bound->SequenceNumber;
                    if (QuicPacketBuilderAddFrame(Builder, QUIC_FRAME_REMOVE_ADDRESS, TRUE)) {
                        return TRUE;
                    }
                } else {
                    RanOutOfRoom = TRUE;
                    break;
                }
            }

            if (Entry == &Connection->BoundAddresses) {
                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_REMOVE_ADDRESS;
            }

            if (Builder->Metadata->FrameCount == QUIC_MAX_FRAMES_PER_PACKET) {
                return TRUE;
            }
        }

        if (!QuicConnIsQMux(Connection) &&
            (Send->SendFlags & QUIC_CONN_SEND_FLAG_STATELESS_PUNCH_ME_NOW)) {

            //
            // One request per packet, and this one is a correctness
            // requirement rather than the politeness the draft phrases it as:
            // a server answers one punch per received packet, so a second
            // request in the same packet is read and dropped. Section 5 says
            // the client SHOULD separate them; our own server is what makes it
            // a MUST in practice.
            //
            // So the loop writes at most one frame and stops, leaving the
            // connection flag up for the next packet to carry the next one.
            //
            for (uint8_t i = 0; i < Connection->Paths.Count; ++i) {
                QUIC_PATH* TempPath = &Connection->Paths.Paths[i];
                if (!TempPath->SendStatelessPunch) {
                    continue;
                }

                QUIC_STATELESS_PUNCH_ME_NOW_EX Frame;
                CxPlatZeroMemory(&Frame, sizeof(Frame));
                Frame.ClientAddress = TempPath->PunchClientAddress;
                Frame.ServerAddress = TempPath->Route.RemoteAddress;

                if (!QuicStatelessPunchMeNowFrameEncode(
                        &Frame,
                        &Builder->DatagramLength,
                        AvailableBufferLength,
                        Builder->Datagram->Buffer)) {
                    RanOutOfRoom = TRUE;
                    break;
                }

                TempPath->SendStatelessPunch = FALSE;
                Connection->PunchRequestsSent++;
                Builder->Metadata->Frames[
                    Builder->Metadata->FrameCount].STATELESS_PUNCH_ME_NOW.PathId =
                        TempPath->ID;
                (void)QuicPacketBuilderAddFrame(
                    Builder,
                    QuicAddrGetFamily(&Frame.ClientAddress) == QUIC_ADDRESS_FAMILY_INET ?
                        QUIC_FRAME_STATELESS_PUNCH_ME_NOW_V4 :
                        QUIC_FRAME_STATELESS_PUNCH_ME_NOW_V6,
                    TRUE);
                //
                // Unconditionally, whether or not the packet is now full: the
                // next request belongs in the next packet either way. The
                // return value of QuicPacketBuilderAddFrame says "the packet is
                // full", which is not the question here.
                //
                break;
            }

            //
            // The flag comes down whether or not more paths are waiting, and
            // that is what keeps one request per packet honest.
            //
            // Leaving it up does not work, and neither does declining to write
            // a second one. The send loop calls this function again while the
            // flag is set, and QuicPacketBuilderPrepare only starts a new
            // packet when the packet type changes -- so a second 1-RTT control
            // write lands in the same packet. Leaving it up therefore put two
            // requests in one packet, where the server reads the first and
            // drops the second. Declining to write instead framed nothing at
            // all, which trips the assert at the end of this function.
            //
            // So at most one request leaves per flush. A flush ends by
            // finalizing its packet, so the next one cannot share it. The
            // queued flush below is what brings the remaining requests out,
            // and QuicSendFlush raises the flag again for each.
            //
            Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_STATELESS_PUNCH_ME_NOW;
            if (QuicSendStatelessPunchPending(Connection)) {
                QuicSendQueueFlush(Send, REASON_CONNECTION_FLAGS);
            }

            if (Builder->Metadata->FrameCount == QUIC_MAX_FRAMES_PER_PACKET) {
                return TRUE;
            }
        }


        if (Send->SendFlags & QUIC_CONN_SEND_FLAG_DATA_BLOCKED) {

            QUIC_DATA_BLOCKED_EX Frame = { Send->OrderedStreamBytesSent };

            if (QuicDataBlockedFrameEncode(
                    &Frame,
                    &Builder->DatagramLength,
                    AvailableBufferLength,
                    Builder->Datagram->Buffer)) {

                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_DATA_BLOCKED;
                if (QuicPacketBuilderAddFrame(Builder, QUIC_FRAME_DATA_BLOCKED, TRUE)) {
                    return TRUE;
                }
            } else {
                RanOutOfRoom = TRUE;
            }
        }

        if ((Send->SendFlags & QUIC_CONN_SEND_FLAG_MAX_DATA)) {

            QUIC_MAX_DATA_EX Frame = { Send->MaxData };

            if (QuicMaxDataFrameEncode(
                    &Frame,
                    &Builder->DatagramLength,
                    AvailableBufferLength,
                    Builder->Datagram->Buffer)) {

                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_MAX_DATA;
                if (QuicPacketBuilderAddFrame(Builder, QUIC_FRAME_MAX_DATA, TRUE)) {
                    return TRUE;
                }
            } else {
                RanOutOfRoom = TRUE;
            }
        }

        if ((Send->SendFlags & QUIC_CONN_SEND_FLAG_MAX_STREAMS_BIDI)) {

            QUIC_MAX_STREAMS_EX Frame = { TRUE, 0 };
            Frame.MaximumStreams =
                QuicConnIsServer(Connection) ?
                    Connection->Streams.Types[STREAM_ID_FLAG_IS_CLIENT | STREAM_ID_FLAG_IS_BI_DIR].MaxTotalStreamCount :
                    Connection->Streams.Types[STREAM_ID_FLAG_IS_SERVER | STREAM_ID_FLAG_IS_BI_DIR].MaxTotalStreamCount;

            if (QuicMaxStreamsFrameEncode(
                    &Frame,
                    &Builder->DatagramLength,
                    AvailableBufferLength,
                    Builder->Datagram->Buffer)) {

                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_MAX_STREAMS_BIDI;
                if (QuicPacketBuilderAddFrame(Builder, QUIC_FRAME_MAX_STREAMS, TRUE)) {
                    return TRUE;
                }
            } else {
                RanOutOfRoom = TRUE;
            }
        }

        if (Send->SendFlags & QUIC_CONN_SEND_FLAG_BIDI_STREAMS_BLOCKED) {

            uint64_t Mask = QuicConnIsServer(Connection) | STREAM_ID_FLAG_IS_BI_DIR;

            QUIC_STREAMS_BLOCKED_EX Frame = {
                TRUE,
                Connection->Streams.Types[Mask].MaxTotalStreamCount
            };

            if (QuicStreamsBlockedFrameEncode(
                    &Frame,
                    &Builder->DatagramLength,
                    AvailableBufferLength,
                    Builder->Datagram->Buffer)) {
                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_BIDI_STREAMS_BLOCKED;
                if (QuicPacketBuilderAddFrame(Builder, QUIC_FRAME_STREAMS_BLOCKED, TRUE)) {
                    return TRUE;
                }
            } else {
                RanOutOfRoom = TRUE;
            }
        }

        if (Send->SendFlags & QUIC_CONN_SEND_FLAG_UNI_STREAMS_BLOCKED) {

            uint64_t Mask = QuicConnIsServer(Connection) | STREAM_ID_FLAG_IS_UNI_DIR;

            QUIC_STREAMS_BLOCKED_EX Frame = {
                FALSE,
                Connection->Streams.Types[Mask].MaxTotalStreamCount
            };

            if (QuicStreamsBlockedFrameEncode(
                    &Frame,
                    &Builder->DatagramLength,
                    AvailableBufferLength,
                    Builder->Datagram->Buffer)) {
                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_UNI_STREAMS_BLOCKED;
                if (QuicPacketBuilderAddFrame(Builder, QUIC_FRAME_STREAMS_BLOCKED_1, TRUE)) {
                    return TRUE;
                }
            } else {
                RanOutOfRoom = TRUE;
            }
        }

        if ((Send->SendFlags & QUIC_CONN_SEND_FLAG_MAX_STREAMS_UNI)) {

            QUIC_MAX_STREAMS_EX Frame = { FALSE };
            Frame.MaximumStreams =
                QuicConnIsServer(Connection) ?
                    Connection->Streams.Types[STREAM_ID_FLAG_IS_CLIENT | STREAM_ID_FLAG_IS_UNI_DIR].MaxTotalStreamCount :
                    Connection->Streams.Types[STREAM_ID_FLAG_IS_SERVER | STREAM_ID_FLAG_IS_UNI_DIR].MaxTotalStreamCount;

            if (QuicMaxStreamsFrameEncode(
                    &Frame,
                    &Builder->DatagramLength,
                    AvailableBufferLength,
                    Builder->Datagram->Buffer)) {

                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_MAX_STREAMS_UNI;
                if (QuicPacketBuilderAddFrame(Builder, QUIC_FRAME_MAX_STREAMS_1, TRUE)) {
                    return TRUE;
                }
            } else {
                RanOutOfRoom = TRUE;
            }
        }

        if (!QuicConnIsQMux(Connection) &&
            (Send->SendFlags & QUIC_CONN_SEND_FLAG_NEW_CONNECTION_ID)) {
            BOOLEAN HasMoreCidsToSend = FALSE;
            BOOLEAN MaxFrameLimitHit = FALSE;
            if (!QuicPathIDSetWriteNewConnectionIDFrame(
                &Connection->PathIDs,
                Builder,
                AvailableBufferLength,
                &HasMoreCidsToSend,
                &MaxFrameLimitHit)) {
                RanOutOfRoom = TRUE;
            }
            if (!HasMoreCidsToSend) {
                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_NEW_CONNECTION_ID;
            }
            if (MaxFrameLimitHit) {
                return TRUE;
            }
        }

        if (!QuicConnIsQMux(Connection) &&
            (Send->SendFlags & QUIC_CONN_SEND_FLAG_RETIRE_CONNECTION_ID)) {
            BOOLEAN HasMoreCidsToSend = FALSE;
            BOOLEAN MaxFrameLimitHit = FALSE;
            if (!QuicPathIDSetWriteRetireConnectionIDFrame(
                &Connection->PathIDs,
                Builder,
                AvailableBufferLength,
                &HasMoreCidsToSend,
                &MaxFrameLimitHit)) {
                RanOutOfRoom = TRUE;
            }

            if (!HasMoreCidsToSend) {
                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_RETIRE_CONNECTION_ID;
            }
            if (MaxFrameLimitHit) {
                return TRUE;
            }
        }

        if ((Send->SendFlags & QUIC_CONN_SEND_FLAG_MAX_PATH_ID)) {

            QUIC_MAX_PATH_ID_EX Frame = { Connection->PathIDs.MaxPathID };

            if (QuicMaxPathIDFrameEncode(
                    &Frame,
                    &Builder->DatagramLength,
                    AvailableBufferLength,
                    Builder->Datagram->Buffer)) {

                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_MAX_PATH_ID;
                if (QuicPacketBuilderAddFrame(Builder, QUIC_FRAME_MAX_PATH_ID, TRUE)) {
                    return TRUE;
                }
            } else {
                RanOutOfRoom = TRUE;
            }
        }

        if ((Send->SendFlags & QUIC_CONN_SEND_FLAG_PATHS_BLOCKED)) {

            QUIC_PATHS_BLOCKED_EX Frame = { Connection->PathIDs.PeerMaxPathID };

            if (QuicPathsBlockedFrameEncode(
                    &Frame,
                    &Builder->DatagramLength,
                    AvailableBufferLength,
                    Builder->Datagram->Buffer)) {

                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_PATHS_BLOCKED;
                if (QuicPacketBuilderAddFrame(Builder, QUIC_FRAME_PATHS_BLOCKED, TRUE)) {
                    return TRUE;
                }
            } else {
                RanOutOfRoom = TRUE;
            }
        }

        if ((Send->SendFlags & QUIC_CONN_SEND_FLAG_PATH_CIDS_BLOCKED)) {

            //
            // One path ID per frame, because the frame names one. The
            // connection flag stays up while any other path ID is still
            // blocked, so the next packet carries the next one.
            //
            // Written here rather than in a per-path function like the
            // challenges: what the frame is about is a path ID's connection
            // IDs, not a path's 4-tuple, so it does not matter which path it
            // travels on -- and a blocked path ID may have no path to travel
            // on at all, which is the case it exists for.
            //
            QUIC_PATHID* Blocked = NULL;
            uint8_t BlockedCount = 0;
            QUIC_PATHID* PathIDs[QUIC_ACTIVE_PATH_ID_LIMIT];
            uint8_t PathIDCount = QUIC_ACTIVE_PATH_ID_LIMIT;
            QuicPathIDSetGetPathIDs(&Connection->PathIDs, PathIDs, &PathIDCount);
            for (uint8_t i = 0; i < PathIDCount; ++i) {
                if (QuicPathIDHasCidsBlockedToSend(PathIDs[i])) {
                    ++BlockedCount;
                    if (Blocked == NULL) {
                        Blocked = PathIDs[i];
                        continue;
                    }
                }
                QuicPathIDRelease(PathIDs[i], QUIC_PATHID_REF_LOOKUP);
            }

            if (Blocked == NULL) {
                //
                // Every blocked path ID has since been served or gone away.
                //
                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_PATH_CIDS_BLOCKED;
            } else {
                QUIC_PATH_CIDS_BLOCKED_EX Frame;
                Frame.PathID = Blocked->ID;
                Frame.NextSequenceNumber =
                    QuicPathIDNextDestCidSequenceNumber(Blocked);

                if (QuicPathCidsBlockedFrameEncode(
                        &Frame,
                        &Builder->DatagramLength,
                        AvailableBufferLength,
                        Builder->Datagram->Buffer)) {

                    Blocked->Flags.SendCidsBlocked = FALSE;
                    //
                    // Cleared only when this was the last one, so the flag
                    // carries the rest. Counted by the scan above, which has
                    // already looked at every path ID.
                    //
                    if (BlockedCount == 1) {
                        Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_PATH_CIDS_BLOCKED;
                    }

                    Builder->Metadata->Frames[Builder->Metadata->FrameCount].PATH_CIDS_BLOCKED.PathID =
                        (uint32_t)Frame.PathID;

                    QuicPathIDRelease(Blocked, QUIC_PATHID_REF_LOOKUP);
                    if (QuicPacketBuilderAddFrame(
                            Builder, QUIC_FRAME_PATH_CIDS_BLOCKED, TRUE)) {
                        return TRUE;
                    }
                    Blocked = NULL;
                } else {
                    RanOutOfRoom = TRUE;
                }
                if (Blocked != NULL) {
                    QuicPathIDRelease(Blocked, QUIC_PATHID_REF_LOOKUP);
                }
            }
        }

        if (!QuicConnIsQMux(Connection) &&
            (Send->SendFlags & QUIC_CONN_SEND_FLAG_ACK_FREQUENCY)) {

            QUIC_ACK_FREQUENCY_EX Frame;
            Frame.SequenceNumber = Connection->SendAckFreqSeqNum;
            Frame.AckElicitingThreshold = Connection->PeerPacketTolerance;
            Frame.RequestedMaxAckDelay = MS_TO_US(QuicConnGetAckDelay(Connection));
            Frame.ReorderingThreshold = Connection->PeerReorderingThreshold;

            if (QuicAckFrequencyFrameEncode(
                    &Frame,
                    &Builder->DatagramLength,
                    AvailableBufferLength,
                    Builder->Datagram->Buffer)) {

                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_ACK_FREQUENCY;
                Builder->Metadata->Frames[
                    Builder->Metadata->FrameCount].ACK_FREQUENCY.Sequence =
                        Frame.SequenceNumber;
                if (QuicPacketBuilderAddFrame(Builder, QUIC_FRAME_ACK_FREQUENCY, TRUE)) {
                    return TRUE;
                }
            } else {
                RanOutOfRoom = TRUE;
            }
        }

        if (Send->SendFlags & QUIC_CONN_SEND_FLAG_DATAGRAM) {
            RanOutOfRoom = QuicDatagramWriteFrame(&Connection->Datagram, Builder);
            if (Builder->Metadata->FrameCount == QUIC_MAX_FRAMES_PER_PACKET) {
                return TRUE;
            }
        }
    }

    if (Send->SendFlags & QUIC_CONN_SEND_FLAG_PING) {

        if (Builder->DatagramLength < AvailableBufferLength) {
            Builder->Datagram->Buffer[Builder->DatagramLength++] = QUIC_FRAME_PING;
            Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_PING;
            if (Connection->KeepAlivePadding) {
                Builder->MinimumDatagramLength =
                    Builder->DatagramLength + Connection->KeepAlivePadding + Builder->EncryptionOverhead;
                if (Builder->MinimumDatagramLength > (uint16_t)Builder->Datagram->Length) {
                    Builder->MinimumDatagramLength = (uint16_t)Builder->Datagram->Length;
                }
            } else {
                Builder->MinimumDatagramLength = (uint16_t)Builder->Datagram->Length;
            }
            if (QuicPacketBuilderAddFrame(Builder, QUIC_FRAME_PING, TRUE)) {
                return TRUE;
            }
        } else {
            RanOutOfRoom = TRUE;
        }
    }

Exit:

    //
    // The only valid reason to not have framed anything is that there was too
    // little room left in the packet to fit anything more.
    //
    CXPLAT_DBG_ASSERT(Builder->Metadata->FrameCount > PrevFrameCount || RanOutOfRoom ||
        CxPlatIsRandomMemoryFailureEnabled());
    UNREFERENCED_PARAMETER(RanOutOfRoom);

    return Builder->Metadata->FrameCount > PrevFrameCount;
}

BOOLEAN
QuicSendCanSendStreamNow(
    _In_ QUIC_STREAM* Stream
    )
{
    CXPLAT_DBG_ASSERT(Stream->SendFlags != 0);

    QUIC_CONNECTION* Connection = Stream->Connection;

    if (QuicConnIsQMux(Connection) || Connection->Crypto.TlsState.WriteKey == QUIC_PACKET_KEY_1_RTT) {
        return QuicStreamCanSendNow(Stream, FALSE);
    }

    if (Connection->Crypto.TlsState.WriteKeys[QUIC_PACKET_KEY_0_RTT] != NULL) {
        return QuicStreamCanSendNow(Stream, TRUE);
    }

    return FALSE;
}

_Success_(return != NULL)
QUIC_STREAM*
QuicSendGetNextStream(
    _In_ QUIC_SEND* Send,
    _Out_ uint32_t* PacketCount
    )
{
    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);
    CXPLAT_DBG_ASSERT(!QuicConnIsClosed(Connection) || CxPlatListIsEmpty(&Send->SendStreams));

    CXPLAT_LIST_ENTRY* Entry = Send->SendStreams.Flink;
    while (Entry != &Send->SendStreams) {

        //
        // TODO: performance: We currently search through blocked
        // streams repeatedly as we loop.
        //

        QUIC_STREAM* Stream = CXPLAT_CONTAINING_RECORD(Entry, QUIC_STREAM, SendLink);
        //
        // Make sure, given the current state of the connection and the stream,
        // that we can use the stream to frame a packet.
        //
        if (QuicSendCanSendStreamNow(Stream)) {

            if (Connection->State.UseRoundRobinStreamScheduling) {
                //
                // Move the stream after any streams of the same priority. Start
                // with the "next" entry in the list and keep going until the
                // next entry's priority is less. Then move the stream before
                // that entry.
                //
                CXPLAT_LIST_ENTRY* LastEntry = Stream->SendLink.Flink;
                while (LastEntry != &Send->SendStreams) {
                    if (Stream->SendPriority >
                        CXPLAT_CONTAINING_RECORD(LastEntry, QUIC_STREAM, SendLink)->SendPriority) {
                        break;
                    }
                    LastEntry = LastEntry->Flink;
                }
                if (LastEntry->Blink != &Stream->SendLink) {
                    CxPlatListEntryRemove(&Stream->SendLink);
                    CxPlatListInsertTail(LastEntry, &Stream->SendLink);
                }

                *PacketCount = QUIC_STREAM_SEND_BATCH_COUNT;

            } else { // FIFO prioritization scheme
                *PacketCount = UINT32_MAX;
            }

            return Stream;
        }

        Entry = Entry->Flink;
    }

    return NULL;
}

BOOLEAN
CxPlatIsRouteReady(
    _In_ QUIC_CONNECTION *Connection,
    _In_ QUIC_PATH* Path
    )
{
    //
    // Make sure the route is resolved before sending packets.
    //
    if (Path->Route.State == RouteResolved) {
        return TRUE;
    }

    //
    // A path that has lost its binding has nothing to resolve a route on. It
    // is reachable: freeing a path ID releases the binding and clears the
    // pointer (QuicPathIDSetTryFreePathID) before QuicPathRemove detaches the
    // path ID, and the last path of a connection is left in the path set
    // rather than removed -- so a flush on a connection winding down can be
    // handed exactly this path, which is what QuicConnChoosePath's fallback
    // answers with when nothing is sendable.
    //
    // Reading Path->Binding->Socket below is then a null dereference. It never
    // showed on the UDP datapaths, where a route counts as resolved as soon as
    // it is set and the line above returns first; the XDP and QTIP legs
    // resolve routes for real, and crashed here on every run of
    // ParameterValidation.ValidateConnectionParam that reached it (#80).
    //
    if (Path->Binding == NULL) {
        return FALSE;
    }

    //
    // We need to set the path challenge flag back on so that when route is resolved,
    // we know we need to continue to send the challenge.
    //
    if (Path->Route.State == RouteUnresolved || Path->Route.State == RouteSuspected) {
        QuicConnAddRef(Connection, QUIC_CONN_REF_ROUTE);
        QUIC_STATUS Status =
            CxPlatResolveRoute(
                Path->Binding->Socket, &Path->Route, Path->ID, (void*)Connection, QuicConnQueueRouteCompletion);
        if (Status == QUIC_STATUS_SUCCESS) {
            QuicConnRelease(Connection, QUIC_CONN_REF_ROUTE);
            return TRUE;
        }
        //
        // Route resolution failed or pended. We need to pause sending.
        //
        CXPLAT_DBG_ASSERT(Status == QUIC_STATUS_PENDING || QUIC_FAILED(Status));
    }
    //
    // Path->Route.State == RouteResolving
    // Can't send now. Once route resolution completes, we will resume sending.
    //
    return FALSE;
}

//
// This function sends a keep alive PING out on every path that needs one. A
// path the peer stops hearing from is eventually abandoned, taking with it the
// capacity the connection was spread across, so each path is kept alive on its
// own. Like path challenges, these cannot be piggybacked onto the active path's
// packet.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicSendPathKeepAlives(
    _In_ QUIC_SEND* Send
    )
{
    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);

    CXPLAT_DBG_ASSERT(Connection->Crypto.TlsState.WriteKeys[QUIC_PACKET_KEY_1_RTT] != NULL);

    for (uint8_t i = 0; i < Connection->Paths.Count; ++i) {

        QUIC_PATH* Path = &Connection->Paths.Paths[i];
        if (!Path->SendKeepAlive ||
            Path->Allowance < QuicPathGetMinSendAllowance(Path)) {
            continue;
        }

        if (!CxPlatIsRouteReady(Connection, Path)) {
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_PATH_KEEP_ALIVE;
            continue;
        }

        QUIC_PACKET_BUILDER Builder = { 0 };
        if (!QuicPacketBuilderInitialize(&Builder, Connection, Path)) {
            continue;
        }
        _Analysis_assume_(Builder.Metadata != NULL);

        if (!QuicPacketBuilderPrepareForControlFrames(
                &Builder, FALSE, QUIC_CONN_SEND_FLAG_PATH_KEEP_ALIVE)) {
            continue;
        }

        uint16_t AvailableBufferLength =
            (uint16_t)Builder.Datagram->Length - Builder.EncryptionOverhead;

        if (Builder.DatagramLength < AvailableBufferLength) {
            Builder.Datagram->Buffer[Builder.DatagramLength++] = QUIC_FRAME_PING;
            if (Connection->KeepAlivePadding) {
                Builder.MinimumDatagramLength =
                    Builder.DatagramLength + Connection->KeepAlivePadding + Builder.EncryptionOverhead;
                if (Builder.MinimumDatagramLength > (uint16_t)Builder.Datagram->Length) {
                    Builder.MinimumDatagramLength = (uint16_t)Builder.Datagram->Length;
                }
            } else {
                Builder.MinimumDatagramLength = (uint16_t)Builder.Datagram->Length;
            }
            (void)QuicPacketBuilderAddFrame(&Builder, QUIC_FRAME_PING, TRUE);
            Path->SendKeepAlive = FALSE;
        } else {
            //
            // No room left in this datagram; try again on the next flush.
            //
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_PATH_KEEP_ALIVE;
        }

        QuicPacketBuilderFinalize(&Builder, TRUE);
        QuicPacketBuilderCleanup(&Builder);
    }
}

//
// Sends an MTU probe out on every path that has one waiting.
//
// The probe has to leave on the path it is measuring. Acknowledgements are
// matched against the sending path's own ProbeSize, so a probe emitted on a
// different path is discarded as out of order and the path that asked for it is
// never measured at all. Like path challenges, these cannot ride the packet
// built for whichever path was chosen for this flush.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicSendPathMtuProbes(
    _In_ QUIC_SEND* Send
    )
{
    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);

    CXPLAT_DBG_ASSERT(Connection->Crypto.TlsState.WriteKeys[QUIC_PACKET_KEY_1_RTT] != NULL);

    for (uint8_t i = 0; i < Connection->Paths.Count; ++i) {

        QUIC_PATH* Path = &Connection->Paths.Paths[i];
        if (!Path->SendMtuProbe) {
            continue;
        }

        //
        // A path in the middle of validation is not measured. Ordering alone
        // does not settle this: the challenge or response may be queued for a
        // later flush, and a full-size probe sent meanwhile spends allowance
        // it needs. There is nothing to lose by waiting -- an unvalidated path
        // carries no traffic yet.
        //
        if (Path->SendChallenge || Path->SendResponse) {
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_DPLPMTUD;
            continue;
        }

        //
        // Amplification limited. The flag goes back up rather than the path
        // being dropped: SendMtuProbe stays set either way, and nothing else
        // re-arms it -- no packet was sent, so loss detection has nothing to
        // discard, and the search-complete timeout only looks at paths whose
        // search has finished. Without this the probe waits for some unrelated
        // path to raise the flag again.
        //
        // Measured against the probe, not against the floor a minimal packet
        // needs and not against the path's current MTU. QuicPacketBuilderPrepare
        // asserts !IsPathMtuDiscovery when the MTU exceeds the allowance, but
        // the datagram it then allocates is ProbeSize, which is larger -- so
        // comparing against the MTU lets a probe overshoot the remaining
        // allowance by the difference. Unreachable today, QuicPathSetValid
        // setting the allowance to UINT32_MAX just before
        // QuicMtuDiscoveryPeerValidated asks for a probe, but the guard should
        // rule out what it claims to.
        //
        const uint16_t ProbeTarget =
            Path->MtuDiscovery.ProbeSize != 0 ? Path->MtuDiscovery.ProbeSize : Path->Mtu;
        if (Path->Allowance < ProbeTarget) {
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_DPLPMTUD;
            continue;
        }

        //
        // Active paths only. The probe carries a PING, which is not a probing
        // frame, so from an address the peer does not believe is in use it
        // reads as the endpoint having migrated there -- and the peer follows.
        // That is measured, not theoretical: probing non-active paths failed
        // two to four of the Delete and Migrate cases per run. Measuring a path
        // deliberately kept out of use needs a padded PATH_CHALLENGE instead,
        // which is a probing frame and carries no such meaning.
        //
        // The request is kept rather than discarded, and the flag deliberately
        // not raised. A path can be validated while not yet active -- the
        // server builds one from a packet on a new address with IsActive clear,
        // and QuicPathSetValid arms the probe without consulting it -- and
        // nothing else would ever re-arm discovery for it: its search is not
        // complete, so QuicMtuDiscoveryCheckSearchCompleteTimeout passes it
        // over. Dropping the request left such a path at MinimumMtu for the
        // life of the connection. QuicSendFlush raises the flag again once the
        // path is in the rotation.
        //
        if (!Path->IsActive) {
            continue;
        }

        //
        // Nor to an address this side has not validated. The challenge branch
        // above covers most of that window, but it closes as soon as the
        // challenge is framed, leaving the wait for the response uncovered --
        // and a probe is full size, so sending one to an address that has not
        // answered yet is the reflection case amplification protection exists
        // for. The allowance check below does not catch it: the only place that
        // clears IsPeerValidated for a peer migration leaves Allowance at
        // UINT32_MAX, and QuicPacketBuilderPrepare's own assert reads
        // "PMTUD always happens after source addr validation", which is the
        // invariant being kept here.
        //
        //
        // A path with no path ID has no congestion controller to ask and no
        // packet number space to send from, so there is nothing to probe with.
        // The path set holds such a path on purpose while it waits for a free
        // path ID (#213).
        //
        if (Path->PathID == NULL) {
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_DPLPMTUD;
            continue;
        }

        if (!Path->IsPeerValidated) {
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_DPLPMTUD;
            continue;
        }

        if (!CxPlatIsRouteReady(Connection, Path)) {
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_DPLPMTUD;
            continue;
        }

        //
        // A probe is a full-size ack-eliciting packet and RFC 8899 has it
        // congestion controlled like any other. It used to be, for free: the
        // flag is not in QUIC_CONN_SEND_FLAGS_BYPASS_CC, so the send loop this
        // was lifted out of dropped it while cwnd was full and picked it up on
        // the next flush. Sending per path means checking that here instead.
        //
        // This has to be asked before the builder is initialized, not after.
        // QuicPacketBuilderInitialize stamps Send->LastFlushTime, which is what
        // the idle DestCid update measures its idle period against -- so a
        // probe that initializes a builder only to give up keeps resetting that
        // clock, and the update never fires.
        //
        if (!QuicCongestionControlCanSend(&Path->PathID->CongestionControl)) {
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_DPLPMTUD;
            continue;
        }

        //
        // Both of these put the flag back up, for the same reason the blocked
        // branches above do: SendMtuProbe stays set but nothing else re-arms
        // the flag. No packet was sent, so loss detection has nothing to
        // discard, and QuicMtuDiscoveryCheckSearchCompleteTimeout only looks at
        // paths that are active and whose search is complete -- neither true of
        // a path being measured while held back. Without this a single
        // transient failure here stops that path's discovery for good, and a
        // path held back by a size requirement could then never qualify.
        //
        QUIC_PACKET_BUILDER Builder = { 0 };
        if (!QuicPacketBuilderInitialize(&Builder, Connection, Path)) {
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_DPLPMTUD;
            continue;
        }
        _Analysis_assume_(Builder.Metadata != NULL);

        if (!QuicPacketBuilderPrepareForPathMtuDiscovery(&Builder)) {
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_DPLPMTUD;
            //
            // Safe to clean up: QuicPacketBuilderPrepare frees its send data
            // and nulls the field on every one of its own failure paths, so the
            // assert in QuicPacketBuilderCleanup holds.
            //
            QuicPacketBuilderCleanup(&Builder);
            continue;
        }

        //
        // The datagram is allocated from the probe size, but that allocation is
        // capped by what the peer said it can receive. A probe that came back
        // smaller than intended would be acknowledged and read as proof of a
        // size that was never sent, so give up on this size rather than
        // measure something false.
        //
        // Giving up is the end of it for this path: SendMtuProbe is cleared and
        // the flag is not put back, so the search stays where it is rather than
        // retrying a size that cannot be sent. That is deliberate -- the cap is
        // the peer's max_udp_payload_size and will not move -- and it should
        // not be reachable anyway, QuicConnGetMaxMtuForPath already clamping
        // the search by that same value.
        //
        const uint16_t Intended =
            MaxUdpPayloadSizeForFamily(
                QuicAddrGetFamily(&Path->Route.RemoteAddress),
                Path->MtuDiscovery.ProbeSize);
        if ((uint16_t)Builder.Datagram->Length < Intended) {
            QuicTraceLogConnInfo(
                MtuProbeTruncated,
                Connection,
                "Path[%u] MTU probe of %hu not sent: peer accepts only %hu",
                Path->ID,
                Intended,
                (uint16_t)Builder.Datagram->Length);
            Path->SendMtuProbe = FALSE;
            QuicPacketBuilderFinalize(&Builder, TRUE);
            QuicPacketBuilderCleanup(&Builder);
            continue;
        }

        Builder.MinimumDatagramLength = (uint16_t)Builder.Datagram->Length;

        const uint16_t AvailableBufferLength =
            (uint16_t)Builder.Datagram->Length - Builder.EncryptionOverhead;

        if (Builder.DatagramLength < AvailableBufferLength) {
            //
            // A PING so the probe is acknowledged, which is the whole point of
            // sending it.
            //
            Builder.Datagram->Buffer[Builder.DatagramLength++] = QUIC_FRAME_PING;
            (void)QuicPacketBuilderAddFrame(&Builder, QUIC_FRAME_PING, TRUE);
            Path->SendMtuProbe = FALSE;
        } else {
            //
            // No room for even one frame, so nothing here is ack-eliciting and
            // the packet could never be read as a measurement. Dropped rather
            // than sent, as the no-room case above is. Not expected to be
            // reachable: the datagram is allocated from the probe size and only
            // a header has been written.
            //
            Path->SendMtuProbe = FALSE;
            QuicPacketBuilderFinalize(&Builder, TRUE);
            QuicPacketBuilderCleanup(&Builder);
            continue;
        }

        QuicPacketBuilderFinalize(&Builder, TRUE);
        QuicPacketBuilderCleanup(&Builder);
    }
}

//
// This function sends a path challenge frame out on all paths that currently
// need one sent.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicSendPathChallenges(
    _In_ QUIC_SEND* Send
    )
{
#pragma warning(push)
#pragma warning(disable:6001) // Using uninitialized memory
    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);

    CXPLAT_DBG_ASSERT(Connection->Crypto.TlsState.WriteKeys[QUIC_PACKET_KEY_1_RTT] != NULL);

    QUIC_PATH_SET* PathSet = &Connection->Paths;
    for (uint8_t i = 0; i < PathSet->Count; ++i) {

        QUIC_PATH* Path = &Connection->Paths.Paths[i];
        if (!Connection->Paths.Paths[i].SendChallenge ||
            Connection->Paths.Paths[i].Allowance < QuicPathGetMinSendAllowance(Path)) {
            continue;
        }

        if (!CxPlatIsRouteReady(Connection, Path)) {
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_PATH_CHALLENGE;
            continue;
        }

        QUIC_PACKET_BUILDER Builder = { 0 };
        if (!QuicPacketBuilderInitialize(&Builder, Connection, Path)) {
            //
            // Kept rather than dropped, the same way the route case above
            // does it: the flag was cleared by the caller before this ran, so
            // a bare continue abandons a challenge the path is still waiting
            // on and the only evidence is the validation timeout three
            // attempts later. Re-raising the flag without QuicSendSetSendFlag
            // arms the next flush without scheduling one, so this cannot spin.
            //
            // #196 was exactly this: a path ID with no source CID fails to
            // initialize here, and the challenge went missing with nothing
            // said. The cause is fixed in QuicConnOpenNewPath, but a silently
            // discarded path challenge is worth not having either way.
            //
            QuicTraceLogConnWarning(
                PathChallengeBuilderFailed,
                Connection,
                "Path[%u] could not start a packet for its challenge",
                Path->ID);
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_PATH_CHALLENGE;
            continue;
        }
        _Analysis_assume_(Builder.Metadata != NULL);

        if (!QuicPacketBuilderPrepareForControlFrames(
                &Builder, FALSE, QUIC_CONN_SEND_FLAG_PATH_CHALLENGE)) {
            //
            // Same reasoning. QuicPacketBuilderPrepareForControlFrames takes
            // the flag so that it can put it back itself when it declines for
            // want of room, but it returns FALSE for reasons that do not --
            // no key for the packet type it chose, for one -- so the flag is
            // re-raised here rather than assumed.
            //
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_PATH_CHALLENGE;
            continue;
        }

        if (!Path->IsMinMtuValidated) {
            //
            // Path challenges need to be padded to at least the same as initial
            // packets to validate min MTU.
            //
            Builder.MinimumDatagramLength =
                MaxUdpPayloadSizeForFamily(
                    QuicAddrGetFamily(&Builder.Path->Route.RemoteAddress),
                    Builder.Path->Mtu);

            if ((uint32_t)Builder.MinimumDatagramLength > Builder.Datagram->Length) {
                //
                // If we're limited by amplification protection, just pad up to
                // that limit instead.
                //
                Builder.MinimumDatagramLength = (uint16_t)Builder.Datagram->Length;
            }
        }

        uint16_t AvailableBufferLength =
            (uint16_t)Builder.Datagram->Length - Builder.EncryptionOverhead;

        QUIC_PATH_CHALLENGE_EX Frame;
        CxPlatCopyMemory(Frame.Data, Path->Challenge, sizeof(Frame.Data));

        BOOLEAN Result =
            QuicPathChallengeFrameEncode(
                QUIC_FRAME_PATH_CHALLENGE,
                &Frame,
                &Builder.DatagramLength,
                AvailableBufferLength,
                Builder.Datagram->Buffer);

        //
        // No assert on Result. QuicPathGetMinSendAllowance keeps amplification
        // protection from squeezing the datagram below this frame at the
        // connection ID lengths msquic itself picks, but a peer may choose a
        // longer one and leave no room. Nothing is framed in that case, and
        // QuicPacketBuilderFinalize undoes the header it wrote and marks the
        // path amplification blocked. SendChallenge stays set, so the challenge
        // goes out once there is allowance for it.
        //
        if (Result) {
            CxPlatCopyMemory(
                Builder.Metadata->Frames[0].PATH_CHALLENGE.Data,
                Frame.Data,
                sizeof(Frame.Data));

            Result = QuicPacketBuilderAddFrame(&Builder, QUIC_FRAME_PATH_CHALLENGE, TRUE);
            CXPLAT_DBG_ASSERT(!Result);
            UNREFERENCED_PARAMETER(Result);

            Path->SendChallenge = FALSE;
        }

    if ((Send->SendFlags & QUIC_CONN_SEND_FLAG_NEW_CONNECTION_ID)) {
            BOOLEAN HasMoreCidsToSend = FALSE;
            BOOLEAN MaxFrameLimitHit = FALSE;
            QuicPathIDSetWriteNewConnectionIDFrame(
                &Connection->PathIDs,
                &Builder,
                AvailableBufferLength,
                &HasMoreCidsToSend,
                &MaxFrameLimitHit);
            if (!HasMoreCidsToSend) {
                Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_NEW_CONNECTION_ID;
            }
        }

        QuicPacketBuilderFinalize(&Builder, TRUE);
        QuicPacketBuilderCleanup(&Builder);
    }
#pragma warning(pop)
}

//
// This function sends an observed-address report out on each path that
// currently needs one, on the path it describes.
//
// Like a path response it cannot be piggybacked onto whatever packet the flush
// happened to build, and for a sharper reason than symmetry: the receiver
// pairs the address in the frame with the local address of the path it arrived
// on -- QUIC_CONNECTION_EVENT_NOTIFY_OBSERVED_ADDRESS is raised with
// `&Path->Route.LocalAddress` taken from the receive path -- so a report that
// travels on a different path tells the peer the wrong thing about the wrong
// address of its own.
//
// This used to read Paths[0] alone, with a "TODO - Support sending on more
// than just active path" against it, and clear the connection flag when that
// path had nothing to send -- which discarded every other path's pending
// report. A peer whose address changed therefore never learned its new
// mapping: the server made a path for the new 4-tuple, QuicPathInitialize
// marked that path as needing a report, and nothing ever sent one.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicSendObservedAddresses(
    _In_ QUIC_SEND* Send
    )
{
#pragma warning(push)
#pragma warning(disable:6001) // Using uninitialized memory
    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);

    CXPLAT_DBG_ASSERT(Connection->Crypto.TlsState.WriteKeys[QUIC_PACKET_KEY_1_RTT] != NULL);

    for (uint8_t i = 0; i < Connection->Paths.Count; ++i) {

        QUIC_PATH* Path = &Connection->Paths.Paths[i];
        if (!Path->SendObservedAddress) {
            continue;
        }

        //
        // A path can be in this array before it is open: QuicConnAddPath
        // leaves one pending with UINT32_MAX of allowance until
        // QuicConnOpenNewPaths runs at handshake confirmation, and
        // QuicConnGetPathForPacket can leave one with no destination CID when
        // there is none unused to give it. SendChallenge and SendResponse are
        // only ever set on an opened path, so their loops need no such test;
        // SendObservedAddress is set by QuicPathInitialize, which runs first.
        //
        // Nothing here can run on a half-built path -- CxPlatIsRouteReady
        // reads Path->Binding->Socket, QuicPacketBuilderInitialize reads
        // Path->PathID->SourceCids and QuicPacketBuilderPrepare reads
        // Path->DestCid->CID -- so the flag is kept and the report waits for
        // the path to finish opening.
        //
        if (Path->Binding == NULL ||
            Path->PathID == NULL ||
            Path->DestCid == NULL) {
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_OBSERVED_ADDRESS;
            continue;
        }

        if (Path->Allowance < QuicPathGetMinSendAllowance(Path)) {
            //
            // Amplification-blocked. Kept rather than dropped: the caller
            // cleared the flag, and nothing else re-raises it when the
            // allowance grows -- QuicPathSetAllowance only queues a flush --
            // so a bare continue would leave SendObservedAddress set with
            // nothing that would ever send it, which is the failure this
            // whole change is about.
            //
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_OBSERVED_ADDRESS;
            continue;
        }

        if (!CxPlatIsRouteReady(Connection, Path)) {
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_OBSERVED_ADDRESS;
            continue;
        }

        QUIC_PACKET_BUILDER Builder = { 0 };
        if (!QuicPacketBuilderInitialize(&Builder, Connection, Path)) {
            //
            // Kept rather than dropped, the way #197 had to teach the path
            // challenges: the caller clears the flag before calling this, so a
            // bare continue abandons a report the path is still waiting on and
            // leaves no trace of having done so. Re-raising the flag without
            // QuicSendSetSendFlag arms the next flush without scheduling one,
            // so this cannot spin.
            //
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_OBSERVED_ADDRESS;
            continue;
        }
        _Analysis_assume_(Builder.Metadata != NULL);

        if (!QuicPacketBuilderPrepareForControlFrames(
                &Builder, FALSE, QUIC_CONN_SEND_FLAG_OBSERVED_ADDRESS)) {
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_OBSERVED_ADDRESS;
            QuicPacketBuilderCleanup(&Builder);
            continue;
        }

        const uint16_t AvailableBufferLength =
            (uint16_t)Builder.Datagram->Length - Builder.EncryptionOverhead;

        QUIC_OBSERVED_ADDRESS_EX Frame;
        Frame.SequenceNumber = Connection->ObservedAddressSequenceNumber;
        Frame.Address = Path->Route.RemoteAddress;

        if (QuicObservedAddressFrameEncode(
                &Frame,
                &Builder.DatagramLength,
                AvailableBufferLength,
                Builder.Datagram->Buffer)) {

            Builder.Metadata->Frames[
                Builder.Metadata->FrameCount].OBSERVED_ADDRESS.Sequence =
                    Connection->ObservedAddressSequenceNumber++;

            BOOLEAN Result =
                QuicPacketBuilderAddFrame(
                    &Builder,
                    QuicAddrGetFamily(&Path->Route.RemoteAddress) == QUIC_ADDRESS_FAMILY_INET ?
                        QUIC_FRAME_OBSERVED_ADDRESS_V4 : QUIC_FRAME_OBSERVED_ADDRESS_V6,
                    TRUE);
            UNREFERENCED_PARAMETER(Result);

            Path->SendObservedAddress = FALSE;
        } else {
            //
            // No room for the frame, which an amplification-limited datagram
            // and a long peer connection ID can produce together.
            // SendObservedAddress stays set and the flag goes back up, so the
            // report is retried once there is room for it.
            //
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_OBSERVED_ADDRESS;
        }

        QuicPacketBuilderFinalize(&Builder, TRUE);
        QuicPacketBuilderCleanup(&Builder);
    }
#pragma warning(pop)
}

//
// This function sends a path response frame out on each path that currently
// needs one sent. A PATH_RESPONSE must be sent on the same network path the
// corresponding PATH_CHALLENGE was received on (RFC 9000, Section 8.2.2), so -
// like path challenges - each response is built into its own packet targeting
// that specific path, rather than being piggybacked onto whatever path the
// connection is actively sending on. Padded to the min MTU (when the path's
// min MTU is not yet validated) so the peer can validate the path's MTU.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicSendPathResponses(
    _In_ QUIC_SEND* Send
    )
{
#pragma warning(push)
#pragma warning(disable:6001) // Using uninitialized memory
    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);

    CXPLAT_DBG_ASSERT(Connection->Crypto.TlsState.WriteKeys[QUIC_PACKET_KEY_1_RTT] != NULL);

    for (uint8_t i = 0; i < Connection->Paths.Count; ++i) {

        QUIC_PATH* Path = &Connection->Paths.Paths[i];
        if (!Path->SendResponse ||
            Path->Allowance < QuicPathGetMinSendAllowance(Path)) {
            continue;
        }

        if (!CxPlatIsRouteReady(Connection, Path)) {
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_PATH_RESPONSE;
            continue;
        }

        QUIC_PACKET_BUILDER Builder = { 0 };
        if (!QuicPacketBuilderInitialize(&Builder, Connection, Path)) {
            continue;
        }
        _Analysis_assume_(Builder.Metadata != NULL);

        if (!QuicPacketBuilderPrepareForControlFrames(
                &Builder, FALSE, QUIC_CONN_SEND_FLAG_PATH_RESPONSE)) {
            continue;
        }

        if (!Path->IsMinMtuValidated) {
            //
            // Path responses need to be padded to at least the same as initial
            // packets to allow the peer to validate min MTU.
            //
            Builder.MinimumDatagramLength =
                MaxUdpPayloadSizeForFamily(
                    QuicAddrGetFamily(&Builder.Path->Route.RemoteAddress),
                    Builder.Path->Mtu);

            if ((uint32_t)Builder.MinimumDatagramLength > Builder.Datagram->Length) {
                //
                // If we're limited by amplification protection, just pad up to
                // that limit instead.
                //
                Builder.MinimumDatagramLength = (uint16_t)Builder.Datagram->Length;
            }
        }

        uint16_t AvailableBufferLength =
            (uint16_t)Builder.Datagram->Length - Builder.EncryptionOverhead;

        QUIC_PATH_RESPONSE_EX Frame = { 0 };
        CxPlatCopyMemory(Frame.Data, Path->Response, sizeof(Frame.Data));

        BOOLEAN Result =
            QuicPathChallengeFrameEncode(
                QUIC_FRAME_PATH_RESPONSE,
                &Frame,
                &Builder.DatagramLength,
                AvailableBufferLength,
                Builder.Datagram->Buffer);

        //
        // No assert on Result, for the same reason as in
        // QuicSendPathChallenges: a long peer connection ID can leave an
        // amplification-limited datagram with no room for the frame.
        // SendResponse stays set so the response is retried.
        //
        if (Result) {
            CxPlatCopyMemory(
                Builder.Metadata->Frames[Builder.Metadata->FrameCount].PATH_RESPONSE.Data,
                Frame.Data,
                sizeof(Frame.Data));

            Result = QuicPacketBuilderAddFrame(&Builder, QUIC_FRAME_PATH_RESPONSE, TRUE);
            CXPLAT_DBG_ASSERT(!Result);
            UNREFERENCED_PARAMETER(Result);

            Path->SendResponse = FALSE;
        }

        QuicPacketBuilderFinalize(&Builder, TRUE);
        QuicPacketBuilderCleanup(&Builder);
    }
#pragma warning(pop)
}

typedef enum QUIC_SEND_RESULT {

    QUIC_SEND_COMPLETE,
    QUIC_SEND_INCOMPLETE,
    QUIC_SEND_DELAYED_PACING

} QUIC_SEND_RESULT;

#pragma warning(push)
#pragma warning(disable:6001) // SAL is confused by the QuicConnAddRef followed by QuicConnRelease.
_IRQL_requires_max_(PASSIVE_LEVEL)
BOOLEAN
QuicSendFlush(
    _In_ QUIC_SEND* Send
    )
{
    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);

    //
    // Raised per flush rather than left up by the writer, because the writer
    // takes it down after one request: see the comment where it does. A flush
    // carries at most one, so a connection with several queued gets them one
    // packet at a time.
    //
    if (QuicSendStatelessPunchPending(Connection)) {
        Send->SendFlags |= QUIC_CONN_SEND_FLAG_STATELESS_PUNCH_ME_NOW;
    }

    //
    // Lowered here rather than only by the writer, because the path ID whose
    // frame it stands for can be freed before the frame is written. Only
    // lowered: raising it is QuicPathIDSetCidsBlocked's job, and doing it here
    // would risk raising it for a packet the writer cannot put the frame in --
    // it writes only at 1-RTT.
    //
    if ((Send->SendFlags & QUIC_CONN_SEND_FLAG_PATH_CIDS_BLOCKED) &&
        !QuicSendPathCidsBlockedPending(Connection)) {
        Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_PATH_CIDS_BLOCKED;
    }

    //
    // A server sends with the CID the client chose until the listener accepts
    // the connection, which is where it takes one of its own. The ack timer
    // firing while the rest of a ClientHello that spans datagrams is still on
    // the way puts a packet ahead of that, and the client then takes the CID
    // that packet carried as ours for the connection: RFC 9000 section 7.2
    // has it discard the ServerHello that follows with a different one
    // (microsoft/msquic#4905). So take ours here instead, before anything goes
    // out, and leave the accept path with nothing to change.
    //
    // A QMux connection has no path ID and sends without a source CID at all,
    // so the NULL test below leaves it alone.
    //
    QUIC_PATHID* InitialPathID = QuicPathGetActive(&Connection->Paths)->PathID;
    if (QuicConnIsServer(Connection) &&
        !Connection->State.ListenerAccepted &&
        InitialPathID != NULL &&
        QuicPathIDSendsWithClientChosenCid(InitialPathID)) {
        QuicPathIDGenerateNewSourceCid(InitialPathID, TRUE);
    }

    QUIC_PATH* Path;
    if (Send->FlushForPacing) {
        Path = Send->PacingPath;
        Send->FlushForPacing = FALSE;
    } else {
        Path = QuicConnChoosePath(Connection);
    }

    CXPLAT_DBG_ASSERT(!Connection->State.HandleClosed);

    //
    // The path chosen may be one that cannot carry anything. QuicConnChoosePath
    // prefers a sendable path and falls back to slot 0 when there is none,
    // because its callers need an answer -- and a path whose path ID has been
    // freed keeps its slot with the path ID and the binding taken away. Its
    // congestion control, packet number spaces and destination CIDs all lived
    // on that path ID, so there is nothing here to send with (#80).
    //
    // QMux is exempt, as it is from the route check below: a QMux connection
    // has no path IDs at all and does not send through a path, so a path
    // without one is its normal state rather than a path on the way out.
    //
    if (!QuicConnIsQMux(Connection) && Path->PathID == NULL) {
        return TRUE;
    }

    if (!QuicConnIsQMux(Connection) && !CxPlatIsRouteReady(Connection, Path)) {
        return TRUE;
    }

    if (Path == Send->PacingPath) {
        QuicConnTimerCancel(Connection, QUIC_CONN_TIMER_PACING);
        QuicPathIDRemoveOutFlowBlockedReason(Path->PathID, QUIC_FLOW_BLOCKED_PACING);
        Send->PacingPath = NULL;
    }
    QuicConnRemoveOutFlowBlockedReason(Connection, QUIC_FLOW_BLOCKED_SCHEDULING);

    if (!QuicConnIsQMux(Connection) && Path->DestCid == NULL) {
        return TRUE;
    }

    uint64_t TimeNow = CxPlatTimeUs64();
    QuicMtuDiscoveryCheckSearchCompleteTimeout(Connection, TimeNow);

    //
    // The DPLPMTUD flag used to be cleared here whenever the path a flush chose
    // was not peer validated, which was sound while a probe could only go on
    // that path. It is consumed per path now, by QuicSendPathMtuProbes, which
    // makes that judgement for each path it visits -- so clearing it here threw
    // away a probe queued for a different path, with SendMtuProbe left set and
    // nothing to re-arm it.
    //
    if (Send->SendFlags == 0 && CxPlatListIsEmpty(&Send->SendStreams)) {
        return TRUE;
    }

    if (QuicConnIsQMux(Connection) &&
        !QuicConnGetQMux(Connection)->TlsState.HandshakeComplete &&
        !QuicConnGetQMux(Connection)->PermitEarlyData) {
        return TRUE;
    }

    //
    // Connection CID changes on idle state after an amount of time
    //
    if (!QuicConnIsQMux(Connection) && 
        Connection->Settings.DestCidUpdateIdleTimeoutMs != 0 &&
        Send->LastFlushTimeValid &&
        CxPlatTimeDiff64(Send->LastFlushTime, TimeNow) >= MS_TO_US(Connection->Settings.DestCidUpdateIdleTimeoutMs)) {
        //
        // InitiatedCidUpdate is not consulted here, and is cleared instead.
        //
        // It exists to stop a change of ours and the peer's answer to it from
        // ping-ponging: while it is set, a peer CID change clears it rather
        // than provoking another change from us. That only needs to hold for
        // as long as an answer might still be coming, and nothing has been
        // sent or received on this path for the whole idle interval, so
        // anything still pending is long over.
        //
        // Leaving it set here is what broke Misc.IdleDestCidChange. It is also
        // raised by QuicPathIDReplaceRetiredCids, for a replacement the peer
        // forced on us with retire_prior_to -- and that one is only ever
        // cleared by a peer CID change, which need never come. A connection
        // that took a forced replacement and then went quiet could not do an
        // idle update again for the rest of its life.
        //
        Path->InitiatedCidUpdate = FALSE;
        if (QuicConnRetireCurrentDestCid(Connection, Path)) {
            Path->InitiatedCidUpdate = TRUE;
        }
    }

    //
    // Send path challenges.
    // `QuicSendPathChallenges` might re-queue a path challenge immediately.
    //
    if (!QuicConnIsQMux(Connection) && Send->SendFlags & QUIC_CONN_SEND_FLAG_PATH_CHALLENGE) {
        Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_PATH_CHALLENGE;
        QuicSendPathChallenges(Send);
    }

    //
    // Send path responses.
    // Each is sent on the path its challenge was received on, so - like path
    // challenges - they cannot be piggybacked onto the active path's packet.
    // `QuicSendPathResponses` might re-queue a response if the route isn't ready.
    //
    if (Send->SendFlags & QUIC_CONN_SEND_FLAG_PATH_RESPONSE) {
        Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_PATH_RESPONSE;
        QuicSendPathResponses(Send);
    }

    //
    // Send observed-address reports.
    // Each has to leave on the path it describes, because the receiver pairs
    // the address in the frame with the local address of the path it arrived
    // on -- so like path challenges these cannot ride the packet built for
    // whichever path this flush chose. `QuicSendObservedAddresses` might
    // re-queue a report if a route isn't ready or there is no room for it.
    //
    // Held back until 1-RTT keys exist, which the old call site got for free
    // by living inside QuicSendWriteFrames' Is1RttEncryptionLevel branch.
    // OBSERVED_ADDRESS is deliberately not in QUIC_CONN_SEND_FLAG_ALLOWED_HANDSHAKE,
    // but that mask is applied further down, after this -- and the flag can
    // genuinely be raised before the handshake finishes, because
    // QuicConnProcessPeerTransportParameters raises it, including from a
    // resumption ticket processed before Start. Without the test
    // QuicSendObservedAddresses would assert on the missing write key.
    //
    // QMux is excluded the way it is at the other sites that reach a path's
    // path ID. The loop's own PathID == NULL test would keep a QMux
    // connection safe, but it re-raises the flag when it skips -- so without
    // this the flag would stay set for the life of the connection and every
    // flush would walk the paths for nothing.
    //
    if (!QuicConnIsQMux(Connection) &&
        (Send->SendFlags & QUIC_CONN_SEND_FLAG_OBSERVED_ADDRESS) &&
        Connection->Crypto.TlsState.WriteKeys[QUIC_PACKET_KEY_1_RTT] != NULL) {
        Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_OBSERVED_ADDRESS;
        QuicSendObservedAddresses(Send);
    }

    //
    // Send MTU probes.
    // Each has to leave on the path it measures, so like path challenges it
    // cannot ride the packet built for whichever path this flush chose.
    // `QuicSendPathMtuProbes` might re-queue if a route isn't ready.
    //
    // These come after challenges and responses, and that order matters. A
    // probe is a full-size datagram; sending one first can spend the
    // amplification allowance a challenge then needs, leaving too little room
    // for the frame -- which QuicSendPathChallenges asserts cannot happen.
    // Validating a path also matters more than measuring one: a challenge that
    // goes unsent long enough removes the path outright.
    //
    //
    // A probe kept from while its path was not active is picked up here, once
    // the path is in the rotation. One place rather than at each of the several
    // sites that set IsActive, and it cannot spin: it only fires for a path
    // QuicSendPathMtuProbes will then send on and clear, or will itself re-raise
    // the flag for.
    //
    for (uint8_t i = 0; i < Connection->Paths.Count; ++i) {
        if (Connection->Paths.Paths[i].SendMtuProbe && Connection->Paths.Paths[i].IsActive) {
            Send->SendFlags |= QUIC_CONN_SEND_FLAG_DPLPMTUD;
            break;
        }
    }

    if (Send->SendFlags & QUIC_CONN_SEND_FLAG_DPLPMTUD) {
        Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_DPLPMTUD;
        QuicSendPathMtuProbes(Send);
    }

    //
    // Send keep alive PINGs.
    // One per path, so - like path challenges - they cannot be piggybacked onto
    // the active path's packet. `QuicSendPathKeepAlives` might re-queue one if
    // the route isn't ready or the datagram filled up.
    //
    if (Send->SendFlags & QUIC_CONN_SEND_FLAG_PATH_KEEP_ALIVE) {
        Send->SendFlags &= ~QUIC_CONN_SEND_FLAG_PATH_KEEP_ALIVE;
        QuicSendPathKeepAlives(Send);
    }

    QUIC_PACKET_BUILDER Builder = { 0 };
    if (!QuicPacketBuilderInitialize(&Builder, Connection, Path)) {
        //
        // If this fails, the connection is in a bad (likely partially
        // uninitialized) state, so just ignore the send flush call. This can
        // happen if a loss detection fires right after shutdown.
        //
        return TRUE;
    }
    _Analysis_assume_(Builder.Metadata != NULL);

    if (!QuicConnIsQMux(Connection)) {
        if (Builder.Path->EcnValidationState == ECN_VALIDATION_CAPABLE) {
            Builder.EcnEctSet = TRUE;
        } else if (Builder.Path->EcnValidationState == ECN_VALIDATION_TESTING) {
            if (Builder.Path->EcnTestingEndingTime != 0) {
                if (!CxPlatTimeAtOrBefore64(TimeNow, Builder.Path->EcnTestingEndingTime)) {
                    Builder.Path->EcnValidationState = ECN_VALIDATION_UNKNOWN;
                    QuicTraceLogConnInfo(
                        EcnValidationUnknown,
                        Connection,
                        "ECN unknown.");
                }
            } else {
                uint64_t ThreePtosInUs =
                    QuicLossDetectionComputeProbeTimeout(
                        &Connection->Paths.Paths[0].PathID->LossDetection,
                        &Connection->Paths.Paths[0],
                        QUIC_CLOSE_PTO_COUNT);
                Builder.Path->EcnTestingEndingTime = TimeNow + ThreePtosInUs;
            }
            Builder.EcnEctSet = TRUE;
        }
    }

    QuicTraceEvent(
        ConnFlushSend,
        "[conn][%p] Flushing Send. Allowance=%u bytes",
        Connection,
        Builder.SendAllowance);

#if DEBUG
    uint32_t DeadlockDetection = 0;
    uint64_t PrevSendFlags = UINT64_MAX;        // N-1
    uint64_t PrevPrevSendFlags = UINT64_MAX;    // N-2
#endif

    QUIC_SEND_RESULT Result = QUIC_SEND_INCOMPLETE;
    QUIC_STREAM* Stream = NULL;
    uint32_t StreamPacketCount = 0;
    do {

        if (!QuicConnIsQMux(Connection) &&
            Path->Allowance < QuicPathGetMinSendAllowance(Path)) {
            QuicTraceLogConnVerbose(
                AmplificationProtectionBlocked,
                Connection,
                "Cannot send any more because of amplification protection");
            Result = QUIC_SEND_COMPLETE;
            break;
        }

        uint64_t SendFlags = Send->SendFlags;
        if (!QuicConnIsQMux(Connection) && Connection->Crypto.TlsState.WriteKey < QUIC_PACKET_KEY_1_RTT) {
            SendFlags &= QUIC_CONN_SEND_FLAG_ALLOWED_HANDSHAKE;
        }
        if (!QuicConnIsQMux(Connection) && Path->Allowance != UINT32_MAX) {
            //
            // Don't try to send datagrams until the peer's source address has
            // been validated because they might not fit in the limited space.
            //
            SendFlags &= ~QUIC_CONN_SEND_FLAG_DATAGRAM;
        }

        if (!QuicConnIsQMux(Connection) && !QuicPacketBuilderHasAllowance(&Builder)) {
            //
            // While we are CC blocked, very few things are still allowed to
            // be sent. If those are queued then we can still send.
            //
            SendFlags &= QUIC_CONN_SEND_FLAGS_BYPASS_CC;
            if (!SendFlags) {
                if (QuicCongestionControlCanSend(&Path->PathID->CongestionControl)) {
                    //
                    // The current pacing chunk is finished. We need to schedule a
                    // new pacing send.
                    //
                    QuicPathIDAddOutFlowBlockedReason(
                        Path->PathID, QUIC_FLOW_BLOCKED_PACING);
                    Send->PacingPath = Path;
                    QuicConnTimerSet(
                        Connection,
                        QUIC_CONN_TIMER_PACING,
                        QUIC_SEND_PACING_INTERVAL);
                    Result = QUIC_SEND_DELAYED_PACING;
                } else {
                    //
                    // No pure ACKs to send right now. All done sending for now.
                    //
                    Result = QUIC_SEND_COMPLETE;
                }
                break;
            }
        }

        //
        // We write data to packets in the following order:
        //
        //   1. Connection wide control data.
        //   2. Path MTU discovery packets.
        //   3. Stream (control and application) data.
        //

        BOOLEAN WrotePacketFrames = FALSE;
        BOOLEAN FlushBatchedDatagrams = FALSE;
        //
        // The excluded flags are sent per path, above, and are re-raised there
        // when a path could not take one yet. Treating a re-raised one as a
        // reason to build a packet on the active path would produce a packet
        // with nothing in it, since the frame belongs to a different path.
        //
        BOOLEAN SendConnectionControlData =
            (SendFlags & ~(QUIC_CONN_SEND_FLAG_DPLPMTUD |
                            QUIC_CONN_SEND_FLAG_PATH_CHALLENGE |
                            QUIC_CONN_SEND_FLAG_PATH_RESPONSE |
                            QUIC_CONN_SEND_FLAG_PATH_KEEP_ALIVE)) != 0;
        if (SendConnectionControlData) {
            CXPLAT_DBG_ASSERT(QuicSendCanSendFlagsNow(Send));
            if (!QuicPacketBuilderPrepareForControlFrames(
                    &Builder,
                    Send->TailLossProbeNeeded,
                    SendFlags & ~QUIC_CONN_SEND_FLAG_DPLPMTUD)) {
                break;
            }
            WrotePacketFrames = QuicSendWriteFrames(Send, &Builder);
        } else if (Stream != NULL ||
            (Stream = QuicSendGetNextStream(Send, &StreamPacketCount)) != NULL) {
            if (!QuicPacketBuilderPrepareForStreamFrames(
                    &Builder,
                    Send->TailLossProbeNeeded)) {
                break;
            }

            if (!QuicConnIsQMux(Connection)) {
                //
                // Write any ACK frames if we have them.
                //
                BOOLEAN WroteAckFrames;
                QuicSendWritePathAckFrames(Connection, &Builder, FALSE, &WroteAckFrames);
                WrotePacketFrames |= WroteAckFrames;
            }

            //
            // Write the stream frames.
            //
            WrotePacketFrames |= QuicStreamSendWrite(Stream, &Builder);

            if (Stream->SendFlags == 0 && Stream->SendLink.Flink != NULL) {
                //
                // If the stream no longer has anything to send, remove it from the
                // list and release Send's reference on it.
                //
                CxPlatListEntryRemove(&Stream->SendLink);
                Stream->SendLink.Flink = NULL;
                QuicStreamRelease(Stream, QUIC_STREAM_REF_SEND);
                Stream = NULL;

            } else if ((WrotePacketFrames && --StreamPacketCount == 0) ||
                !QuicSendCanSendStreamNow(Stream)) {
                //
                // Try a new stream next loop iteration.
                //
                Stream = NULL;
            }

        } else {
            //
            // Nothing else left to send right now.
            //
            Result = QUIC_SEND_COMPLETE;
            break;
        }

        Send->TailLossProbeNeeded = FALSE;

        if (!WrotePacketFrames ||
            Builder.Metadata->FrameCount == QUIC_MAX_FRAMES_PER_PACKET ||
            Builder.Datagram->Length - Builder.DatagramLength < QUIC_MIN_PACKET_SPARE_SPACE) {

            //
            // We now have enough data in the current packet that we should
            // finalize it.
            //
            if ((!QuicConnIsQMux(Connection) && !QuicPacketBuilderFinalize(&Builder, !WrotePacketFrames || FlushBatchedDatagrams)) ||
                (QuicConnIsQMux(Connection) && !QuicPacketBuilderQMuxFinalize(&Builder, !WrotePacketFrames || FlushBatchedDatagrams))) {
                //
                // Don't have any more space to send.
                //
                break;
            }
        }

#if DEBUG
        CXPLAT_DBG_ASSERT(++DeadlockDetection < 1000);
        UNREFERENCED_PARAMETER(PrevPrevSendFlags); // Used in debugging only
        PrevPrevSendFlags = PrevSendFlags;
        PrevSendFlags = SendFlags;
#endif

    } while (Builder.SendData != NULL ||
        Builder.TotalCountDatagrams < QUIC_MAX_DATAGRAMS_PER_SEND);

    if (Builder.SendData != NULL) {
        //
        // Final send, if there is anything left over.
        //
        if (!QuicConnIsQMux(Connection)) {
            QuicPacketBuilderFinalize(&Builder, TRUE);
        } else {
            QuicPacketBuilderQMuxFinalize(&Builder, TRUE);
        }
        CXPLAT_DBG_ASSERT(Builder.SendData == NULL);
    }

    QuicPacketBuilderCleanup(&Builder);

    if (Builder.InitialKeysDiscarded &&
        (Send->SendFlags != 0 || !CxPlatListIsEmpty(&Send->SendStreams))) {
        //
        // Initial keys were discarded mid-flush, which may have freed
        // send allowance. Schedule a new flush if anything is still queued.
        //
        Result = QUIC_SEND_INCOMPLETE;
    }

    QuicTraceLogConnVerbose(
        SendFlushComplete64,
        Connection,
        "Flush complete flags=0x%llx",
        Send->SendFlags);

    if (Result == QUIC_SEND_INCOMPLETE) {
        //
        // The send is limited by the scheduling logic.
        //
        QuicConnAddOutFlowBlockedReason(Connection, QUIC_FLOW_BLOCKED_SCHEDULING);

        //
        // We have more data to send so we need to make sure a flush send
        // operation is queued to send the rest.
        //
        QuicSendQueueFlush(&Connection->Send, REASON_SCHEDULING);

        if (Builder.TotalCountDatagrams + 1 > Connection->PeerPacketTolerance) {
            //
            // We're scheduling limited, so we should tell the peer to use our
            // (max) batch size + 1 as the peer tolerance as a hint that they
            // should expect more than a single batch before needing to send an
            // acknowledgment back.
            //
            QuicConnUpdatePeerPacketTolerance(Connection, Builder.TotalCountDatagrams + 1);
        }

    } else if (Builder.TotalCountDatagrams > Connection->PeerPacketTolerance) {
        //
        // If we aren't scheduling limited, we should just use the current batch
        // size as the packet tolerance for the peer to use for acknowledging
        // packets.
        //
        // Temporarily disabled for now.
        //QuicConnUpdatePeerPacketTolerance(Connection, Builder.TotalCountDatagrams);
    }

    //
    // Clears the SendQueue list of not sent packets if the flag is applied
    //
    QuicDatagramCancelBlocked(Connection);

    return Result != QUIC_SEND_INCOMPLETE;
}
#pragma warning(pop)

_IRQL_requires_max_(DISPATCH_LEVEL)
void
QuicSendStartDelayedAckTimer(
    _In_ QUIC_SEND* Send
    )
{
    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);

    CXPLAT_DBG_ASSERT(Connection->Settings.MaxAckDelayMs != 0);
    if (!Send->DelayedAckTimerActive &&
        !(Send->SendFlags & QUIC_CONN_SEND_FLAG_ACK) &&
        !Connection->State.ClosedLocally &&
        !Connection->State.ClosedRemotely) {

        QuicTraceLogConnVerbose(
            StartAckDelayTimer,
            Connection,
            "Starting ACK_DELAY timer for %u ms",
            Connection->Settings.MaxAckDelayMs);
        QuicConnTimerSet(
            Connection,
            QUIC_CONN_TIMER_ACK_DELAY,
            MS_TO_US(Connection->Settings.MaxAckDelayMs)); // TODO - Use smaller timeout when handshake data is outstanding.
        Send->DelayedAckTimerActive = TRUE;
    }
}

_IRQL_requires_max_(DISPATCH_LEVEL)
void
QuicSendProcessDelayedAckTimer(
    _In_ QUIC_SEND* Send
    )
{
    CXPLAT_DBG_ASSERT(Send->DelayedAckTimerActive);
    CXPLAT_DBG_ASSERT(!(Send->SendFlags & QUIC_CONN_SEND_FLAG_ACK));
    Send->DelayedAckTimerActive = FALSE;

    QUIC_CONNECTION* Connection = QuicSendGetConnection(Send);

    BOOLEAN AckElicitingPacketsToAcknowledge =
        QuicSendHasAckElicitingPacketsToAcknowledge(Connection);

    CXPLAT_DBG_ASSERT(AckElicitingPacketsToAcknowledge);
    if (AckElicitingPacketsToAcknowledge) {
        Send->SendFlags |= QUIC_CONN_SEND_FLAG_ACK;
    }

    QuicSendValidate(Send);
}
