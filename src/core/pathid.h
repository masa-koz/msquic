/*++
    Copyright (c) Microsoft Corporation.
    Licensed under the MIT License.
--*/
#ifdef QUIC_CLOG
#include "pathid.h.clog.h"
#endif

//
// Different flags of a pathid.
// Note - Keep quictypes.h's copy up to date.
//
typedef union QUIC_PATHID_FLAGS {
    uint64_t AllFlags;
    struct {
        BOOLEAN InPathIDTable           : 1;    // The path id is currently in the connection's table.
        BOOLEAN InUse                   : 1;    // The path id is currently in use.
        BOOLEAN Abandoned               : 1;
        //
        // A PATH_ABANDON for this path ID needs to go out.
        //
        // On the path ID and not the path, because the path may not exist. A
        // path ID the peer opened towards us and never got a packet through
        // on has no QUIC_PATH bound, and that is exactly the case that has to
        // be able to answer an abandon: without the answer the peer never
        // sets its own Abandoned, never frees the path ID, and never gets its
        // QUIC_PATH slot back.
        //
        BOOLEAN SendAbandon             : 1;
        BOOLEAN WaitClose               : 1;    
        BOOLEAN Closed                  : 1;    
        BOOLEAN Started                 : 1;    // The path id has started.
        BOOLEAN Freed                   : 1;    // The path id has been freed.
        BOOLEAN LocalBlocked            : 1;    // The path id is blocked by local restriction.
        BOOLEAN PeerBlocked             : 1;    // The path id is blocked by peer restriction.
        BOOLEAN PathRemovedIndicated    : 1;    // PATH_REMOVED has been given to the application.
        BOOLEAN RemovedAddressesValid   : 1;    // Removed*Address hold the detached path's addresses.
        //
        // Something wanted a destination CID for this path ID and there was
        // none unused, and the peer has not answered yet.
        //
        // On the path ID rather than the path, because the shortage is the
        // path ID's -- the path that wanted one may not exist yet, which is
        // exactly the case that cannot be opened without it.
        //
        // Two bits, because the shortage and the frame are not the same
        // thing. CidsBlocked is the shortage, and lasts until a CID for this
        // path ID arrives; SendCidsBlocked is one frame waiting to be
        // written, and the writer takes it down. Asking once per shortage
        // rather than once per attempt is what the frame is for -- a
        // reconciler that retries every hold-down must not put a frame on the
        // wire every hold-down, least of all an ack-eliciting one, which
        // would hold the idle timeout open for as long as the peer stayed
        // unable to help.
        //
        BOOLEAN CidsBlocked             : 1;
        BOOLEAN SendCidsBlocked         : 1;
        //
        // The status the peer last sent for this path ID -- PATH_AVAILABLE or
        // PATH_BACKUP -- and whether it has sent one at all.
        //
        // On the path ID rather than the path, because a status can arrive
        // before there is a path in a state to carry it: before the QUIC_PATH
        // is bound, and before this end has validated the path. The peer sends
        // one frame per change of its own mind, not one per attempt, so a
        // status dropped on arrival is never repeated -- and the path then
        // becomes active behind the peer's back. Remembered here and applied
        // when the path becomes usable; see QuicPathSetActive.
        //
        BOOLEAN PeerStatusKnown         : 1;
        BOOLEAN PeerStatusActive        : 1;
        //
        // The status this end last asked for with QUIC_PARAM_CONN_PATH_STATUS,
        // which is also what the peer was last told about this path.
        //
        // Kept for the same reason as the pair above, in the other direction:
        // the application can ask before the path is in a state to show it,
        // and activating the path later must not answer a question the
        // application has already answered. It also says what the peer
        // believes, which is what decides whether there is a frame to send.
        //
        BOOLEAN LocalStatusKnown        : 1;
        BOOLEAN LocalStatusActive       : 1;
    };
} QUIC_PATHID_FLAGS;

//
// Different references on a PathID.
//
typedef enum QUIC_PATHID_REF {

    QUIC_PATHID_REF_PATHID_SET,
    QUIC_PATHID_REF_PATH,
    QUIC_PATHID_REF_SEND,
    QUIC_PATHID_REF_SEND_PACKET,
    QUIC_PATHID_REF_LOOKUP,
    QUIC_PATHID_REF_OPERATION,

    QUIC_PATHID_REF_COUNT

} QUIC_PATHID_REF;

//
// Per PathID statistics.
//
typedef struct QUIC_PATHID_STATS {
    struct {
        uint64_t TotalPackets;          // QUIC packets; could be coalesced into fewer UDP datagrams.
        uint64_t RetransmittablePackets;
        uint64_t SuspectedLostPackets;
        uint64_t SpuriousLostPackets;   // Actual lost is (SuspectedLostPackets - SpuriousLostPackets)

        uint64_t TotalBytes;            // Sum of UDP payloads
        uint64_t TotalStreamBytes;      // Sum of stream payloads

        uint32_t CongestionCount;
        uint32_t EcnCongestionCount;
        uint32_t PersistentCongestionCount;
    } Send;

    struct {
        uint64_t TotalPackets;          // QUIC packets; could be coalesced into fewer UDP datagrams.
        uint64_t ReorderedPackets;      // Packets where packet number is less than highest seen.
        uint64_t DuplicatePackets;
        uint64_t DecryptionFailures;    // Count of packets that failed to decrypt.
        uint64_t ValidPackets;          // Count of packets that successfully decrypted or had no encryption.
        uint64_t ValidAckFrames;        // Count of receive ACK frames.

        uint64_t TotalBytes;            // Sum of UDP payloads
        uint64_t TotalStreamBytes;      // Sum of stream payloads
    } Recv;
} QUIC_PATHID_STATS;

//
// This structure represents all the per path id specific data.
//
typedef struct QUIC_PATHID {

    QUIC_CONNECTION* Connection;

    QUIC_PATH* Path;

    //
    // Unique identifier.
    //
    uint32_t ID;

    //
    // The current flags for this path id.
    //
    QUIC_PATHID_FLAGS Flags;

    //
    // The entry in the connection's hashtable of path ids.
    //
    CXPLAT_HASHTABLE_ENTRY TableEntry;

    //
    // The list of connection IDs used for receiving.
    //
    CXPLAT_SLIST_ENTRY SourceCids;

    //
    // The list of connection IDs used for sending. Given to us by the peer.
    //
    CXPLAT_LIST_ENTRY DestCids;

    //
    // Number of non-retired desintation CIDs we currently have cached.
    //
    uint8_t DestCidCount;

    //
    // Number of retired desintation CIDs we currently have cached.
    //
    uint8_t RetiredDestCidCount;

    //
    // The maximum number of source CIDs to give the peer. This is a minimum of
    // what we're willing to support and what the peer is willing to accept.
    //
    uint8_t SourceCidLimit;

    //
    // The sequence number to use for the next source CID.
    //
    QUIC_VAR_INT NextSourceCidSequenceNumber;

    //
    // The most recent Retire Prior To field received in a NEW_CONNECTION_ID
    // frame.
    //
    QUIC_VAR_INT RetirePriorTo;

    uint64_t CloseTime;

    //
    // The addresses the path had, captured by QuicPathRemove as it detaches
    // the path, so a PATH_REMOVED indicated afterwards still reports the
    // right one.
    //
    QUIC_ADDR RemovedLocalAddress;
    QUIC_ADDR RemovedRemoteAddress;

    //
    // Per-encryption level packet space information.
    //
    QUIC_PACKET_SPACE* Packets[QUIC_ENCRYPT_LEVEL_COUNT];

    //
    // Manages all the information for outstanding sent packets.
    //
    QUIC_LOSS_DETECTION LossDetection;

    //
    // Congestion control state.
    //
    QUIC_CONGESTION_CONTROL CongestionControl;

    //
    // The next packet number to use.
    //
    uint64_t NextPacketNumber;

    //
    // The most recently skipped packet number (UINT64_MAX if none). A skipped
    // packet number is never actually sent, so if the peer ever ACKs it we know
    // it is an injection/optimistic-ACK attack. These must track the same
    // counter as NextPacketNumber (which is per-path id), otherwise a legitimate
    // ACK of a real packet number can be misdetected as an attack.
    //
    uint64_t SkippedPacketNumber;

    //
    // The packet number at which to skip next.
    //
    uint64_t NextSkippedPacketNumber;

    //
    // Statistics
    //
    QUIC_PATHID_STATS Stats;

    //
    // Number of references to the handle.
    //
    CXPLAT_REF_COUNT RefCount;

#if DEBUG
    short RefTypeCount[QUIC_PATHID_REF_COUNT];
#endif

    //
    // Why this end abandoned the path, for the Error Code field of the
    // PATH_ABANDON frame (RFC 10069 section 4.2). Set by
    // QuicPathIDAbandonLocally, which the reason is passed to, because the
    // frame is written long after the decision is made and the writer has no
    // way to tell a dead interface from an application's request.
    //
    QUIC_VAR_INT AbandonErrorCode;

    uint64_t StatusSendSeq;

    uint64_t StatusRecvSeq;

    //
    // Set of current reasons sending more packets is currently blocked.
    //
    uint8_t OutFlowBlockedReasons; // Set of QUIC_FLOW_BLOCKED_* flags

    //
    // PathID blocked timings.
    //
    struct {
        QUIC_FLOW_BLOCKED_TIMING_TRACKER Pacing;
        QUIC_FLOW_BLOCKED_TIMING_TRACKER AmplificationProt;
        QUIC_FLOW_BLOCKED_TIMING_TRACKER CongestionControl;
    } BlockedTimings;

} QUIC_PATHID;

//
// Allocates and partially initializes a new path id object.
//
_IRQL_requires_max_(DISPATCH_LEVEL)
QUIC_STATUS
QuicPathIDInitialize(
    _In_ QUIC_CONNECTION* Connection,
    _Outptr_ _At_(*NewPathID, __drv_allocatesMem(Mem))
        QUIC_PATHID** NewPathID
    );

//
// Free the path id object.
//
_IRQL_requires_max_(DISPATCH_LEVEL)
void
QuicPathIDFree(
    _In_ __drv_freesMem(Mem) QUIC_PATHID* PathID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicPathIDAddDestCID(
    _Inout_ QUIC_PATHID* PathID,
    _In_ QUIC_CID_LIST_ENTRY *DestCid
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicPathIDAddSourceCID(
    _Inout_ QUIC_PATHID* PathID,
    _In_ QUIC_CID_SLIST_ENTRY *SourceCid,
    _In_ BOOLEAN IsInitial
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicPathIDFreeSourceCids(
    _Inout_ QUIC_PATHID* PathID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicPathIDProcessPathCloseTimerOperation(
    _Inout_ QUIC_PATHID* PathID
    );

//
// Gives the application QUIC_CONNECTION_EVENT_PATH_REMOVED for this path ID,
// at most once in its lifetime. One path going away reaches two places that
// want to report it -- abandoning it, and the peer acknowledging our
// PATH_ABANDON -- and an application that frees per-path state in that handler
// must not be told twice.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicPathIDIndicatePathRemoved(
    _Inout_ QUIC_PATHID* PathID
    );

//
// Abandons this path ID on our own initiative: stops it being selected for
// sending, queues a PATH_ABANDON frame for the peer, and starts the close
// timer. Idempotent. Requires PathID->Path to be non-NULL.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicPathIDAbandonLocally(
    _Inout_ QUIC_PATHID* PathID,
    _In_ QUIC_VAR_INT ErrorCode
    );

//
// Tracing rundown for the pathid.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicPathIDTraceRundown(
    _In_ QUIC_PATHID* PathID
    );

//
// Whether a packet sent now would carry the CID the client chose rather than
// one of ours.
//
BOOLEAN
QuicPathIDSendsWithClientChosenCid(
    _In_ const QUIC_PATHID* PathID
    );

//
// Generates a new source connection ID.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
QUIC_CID_SLIST_ENTRY*
QuicPathIDGenerateNewSourceCid(
    _In_ QUIC_PATHID* PathID,
    _In_ BOOLEAN IsInitial
    );

//
// Generates any necessary source CIDs.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicPathIDGenerateNewSourceCids(
    _In_ QUIC_PATHID* PathID,
    _In_ BOOLEAN ReplaceExistingCids
    );

//
// Look up a source CID by sequence number.
//
_IRQL_requires_max_(DISPATCH_LEVEL)
_Success_(return != NULL)
QUIC_INLINE
QUIC_CID_SLIST_ENTRY*
QuicPathIDGetSourceCidFromSeq(
    _In_ QUIC_PATHID* PathID,
    _In_ QUIC_VAR_INT SequenceNumber,
    _In_ BOOLEAN RemoveFromList,
    _Out_ BOOLEAN* IsLastCid
    )
{
    for (CXPLAT_SLIST_ENTRY** Entry = &PathID->SourceCids.Next;
            *Entry != NULL;
            Entry = &(*Entry)->Next) {
        QUIC_CID_SLIST_ENTRY* SourceCid =
            CXPLAT_CONTAINING_RECORD(
                *Entry,
                QUIC_CID_SLIST_ENTRY,
                Link);
        if (SourceCid->CID.SequenceNumber == SequenceNumber) {
            if (RemoveFromList) {
                while (SourceCid->HashEntries.Next != NULL) {
                    QUIC_CID_HASH_ENTRY* CID =
                        CXPLAT_CONTAINING_RECORD(
                            CxPlatListPopEntry(&SourceCid->HashEntries),
                            QUIC_CID_HASH_ENTRY,
                            Link);
                    QuicBindingRemoveSourceConnectionID(
                        CID->Binding,
                        CID);
                    CXPLAT_FREE(CID, QUIC_POOL_CIDHASH);
                }
                QuicTraceEvent(
                    ConnSourceCidRemoved,
                    "[conn][%p][pathid][%u] (SeqNum=%llu) Removed Source CID: %!CID!",
                    PathID->Connection,
                    PathID->ID,
                    SourceCid->CID.SequenceNumber,
                    CASTED_CLOG_BYTEARRAY(SourceCid->CID.Length, SourceCid->CID.Data));
                *Entry = (*Entry)->Next;
            }
            *IsLastCid = PathID->SourceCids.Next == NULL;
            return SourceCid;
        }
    }
    return NULL;
}

//
// Look up a source CID by data buffer.
//
_IRQL_requires_max_(DISPATCH_LEVEL)
QUIC_INLINE
QUIC_CID_SLIST_ENTRY*
QuicPathIDGetSourceCidFromBuf(
    _In_ QUIC_PATHID* PathID,
    _In_ uint8_t CidLength,
    _In_reads_(CidLength)
        const uint8_t* CidBuffer
    )
{
    for (CXPLAT_SLIST_ENTRY* Entry = PathID->SourceCids.Next;
            Entry != NULL;
            Entry = Entry->Next) {
        QUIC_CID_SLIST_ENTRY* SourceCid =
            CXPLAT_CONTAINING_RECORD(
                Entry,
                QUIC_CID_SLIST_ENTRY,
                Link);
        if (CidLength == SourceCid->CID.Length &&
            memcmp(CidBuffer, SourceCid->CID.Data, CidLength) == 0) {
            return SourceCid;
        }
    }
    return NULL;
}

_IRQL_requires_max_(PASSIVE_LEVEL)
QUIC_VAR_INT
QuicPathIDNextDestCidSequenceNumber(
    _In_ const QUIC_PATHID* PathID
    );

//
// Records that this path ID has no destination CID to give out and asks the
// peer for more. Returns whether a frame was newly queued, which is a caller's
// cue to flush; a shortage already outstanding queues nothing.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
BOOLEAN
QuicPathIDSetCidsBlocked(
    _In_ QUIC_PATHID* PathID
    );

//
// The shortage is over: a destination CID for this path ID arrived. Drops the
// request with it, so a frame still unwritten is not sent asking for what the
// connection now has.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicPathIDClearCidsBlocked(
    _In_ QUIC_PATHID* PathID
    );

//
// Whether this path ID still has a PATH_CIDS_BLOCKED to put on the wire. A
// path ID being torn down does not ask for connection IDs -- the peer cannot
// have been asked for a path ID it has been told to abandon -- and the
// abandon can come from either side, so the question is asked of the flags
// rather than cleared at each of the places a path ID can start dying.
//
_IRQL_requires_max_(DISPATCH_LEVEL)
QUIC_INLINE
BOOLEAN
QuicPathIDHasCidsBlockedToSend(
    _In_ const QUIC_PATHID* PathID
    )
{
    return
        PathID->Flags.SendCidsBlocked &&
        !PathID->Flags.Abandoned &&
        !PathID->Flags.Closed;
}

_IRQL_requires_max_(PASSIVE_LEVEL)
QUIC_CID_LIST_ENTRY*
QuicPathIDGetUnusedDestCid(
    _In_ const QUIC_PATHID* PathID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
void
QuicPathIDRetireCid(
    _In_ QUIC_PATHID* PathID,
    _In_ QUIC_CID_LIST_ENTRY* DestCid
    );

//
// Retires the currently used destination connection ID.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
BOOLEAN
QuicPathIDRetireCurrentDestCid(
    _In_ QUIC_PATHID* PathID,
    _In_ QUIC_PATH* Path
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
BOOLEAN
QuicPathIDOnRetirePriorToUpdated(
    _In_ QUIC_PATHID* PathID
    );

_IRQL_requires_max_(PASSIVE_LEVEL)
BOOLEAN
QuicPathIDReplaceRetiredCids(
    _In_ QUIC_PATHID* PathID
    );

//
// Updates the current destination CID to the received packet's source CID, if
// not already equal. Only used during the handshake, on the client side.
//
_IRQL_requires_max_(PASSIVE_LEVEL)
BOOLEAN
QuicPathIDUpdateDestCid(
    _In_ QUIC_PATHID* PathID,
    _In_ const QUIC_RX_PACKET* const Packet
    );

//
// Look up a source CID by sequence number.
//
_IRQL_requires_max_(DISPATCH_LEVEL)
QUIC_INLINE
QUIC_CID_LIST_ENTRY*
QuicPathIDGetDestCidFromSeq(
    _In_ QUIC_PATHID* PathID,
    _In_ QUIC_VAR_INT SequenceNumber,
    _In_ BOOLEAN RemoveFromList
    )
{
    for (CXPLAT_LIST_ENTRY* Entry = PathID->DestCids.Flink;
            Entry != &PathID->DestCids;
            Entry = Entry->Flink) {
        QUIC_CID_LIST_ENTRY* DestCid =
            CXPLAT_CONTAINING_RECORD(
                Entry,
                QUIC_CID_LIST_ENTRY,
                Link);
        if (DestCid->CID.SequenceNumber == SequenceNumber) {
            if (RemoveFromList) {
                CxPlatListEntryRemove(Entry);
            }
            return DestCid;
        }
    }
    return NULL;
}

_IRQL_requires_max_(PASSIVE_LEVEL)
BOOLEAN
QuicPathIDAssignCids(
    _In_ QUIC_PATHID* PathID
    );

//
// Writes a PATH_ABANDON frame for this path ID, if it has one waiting.
//
// Takes the same shape as QuicPathIDWriteNewConnectionIDFrame below: every
// path ID is visited even once the packet is full, so each can say it still
// has something to send and the caller keeps the send flag raised.
//
_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
QuicPathIDWritePathAbandonFrame(
    _In_ QUIC_PATHID* PathID,
    _Inout_ QUIC_PACKET_BUILDER* Builder,
    _In_ uint16_t AvailableBufferLength,
    _Inout_ BOOLEAN* HasMoreToSend,
    _Inout_ BOOLEAN* MaxFrameLimitHit,
    _In_ BOOLEAN NoRoom
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
QuicPathIDWriteNewConnectionIDFrame(
    _In_ QUIC_PATHID* PathID,
    _Inout_ QUIC_PACKET_BUILDER* Builder,
    _In_ uint16_t AvailableBufferLength,
    _Inout_ BOOLEAN* HasMoreCidsToSend,
    _Inout_ BOOLEAN* MaxFrameLimitHit,
    _In_ BOOLEAN NoRoom
    );

_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
QuicPathIDWriteRetireConnectionIDFrame(
    _In_ QUIC_PATHID* PathID,
    _Inout_ QUIC_PACKET_BUILDER* Builder,
    _In_ uint16_t AvailableBufferLength,
    _Inout_ BOOLEAN* HasMoreCidsToSend,
    _Inout_ BOOLEAN* MaxFrameLimitHit,
    _In_ BOOLEAN NoRoom
    );

//
// Adds a ref to a PathID.
//
_IRQL_requires_max_(DISPATCH_LEVEL)
QUIC_INLINE
void
QuicPathIDAddRef(
    _In_ QUIC_PATHID* PathID,
    _In_ QUIC_PATHID_REF Ref
    )
{
    CXPLAT_DBG_ASSERT(PathID->Connection);
    CXPLAT_DBG_ASSERT(PathID->RefCount > 0);

#if DEBUG
    InterlockedIncrement16((volatile short*)&PathID->RefTypeCount[Ref]);
#else
    UNREFERENCED_PARAMETER(Ref);
#endif

    CxPlatRefIncrement(&PathID->RefCount);
}

//
// Releases a ref on a PathID.
//
#pragma warning(push)
#pragma warning(disable:6014) // SAL doesn't understand ref counts
_IRQL_requires_max_(DISPATCH_LEVEL)
QUIC_INLINE
BOOLEAN
QuicPathIDRelease(
    _In_ __drv_freesMem(Mem) QUIC_PATHID* PathID,
    _In_ QUIC_PATHID_REF Ref
    )
{
    CXPLAT_DBG_ASSERT(PathID->Connection);
    CXPLAT_TEL_ASSERT(PathID->RefCount > 0);

#if DEBUG
    CXPLAT_TEL_ASSERT(PathID->RefTypeCount[Ref] > 0);
    uint16_t result = (uint16_t)InterlockedDecrement16((volatile short*)&PathID->RefTypeCount[Ref]);
    CXPLAT_TEL_ASSERT(result != 0xFFFF);
#else
    UNREFERENCED_PARAMETER(Ref);
#endif

    if (CxPlatRefDecrement(&PathID->RefCount)) {
#if DEBUG
        for (uint32_t i = 0; i < QUIC_PATHID_REF_COUNT; i++) {
            CXPLAT_TEL_ASSERT(PathID->RefTypeCount[i] == 0);
        }
#endif
        QuicPathIDFree(PathID);
        return TRUE;
    }
    return FALSE;
}
#pragma warning(pop)

//
// Helper to get the QUIC_PATHID for a loss detection.
//
QUIC_INLINE
_Ret_notnull_
QUIC_PATHID*
QuicLossDetectionGetPathID(
    _In_ QUIC_LOSS_DETECTION* LossDetection
    )
{
    return CXPLAT_CONTAINING_RECORD(LossDetection, QUIC_PATHID, LossDetection);
}

//
// Helper to get the owning QUIC_PATHID for the congestion control module.
//
QUIC_INLINE
_Ret_notnull_
QUIC_PATHID*
QuicCongestionControlGetPathID(
    _In_ const QUIC_CONGESTION_CONTROL* Cc
    )
{
    return CXPLAT_CONTAINING_RECORD(Cc, QUIC_PATHID, CongestionControl);
}

QUIC_INLINE
void
QuicPathIDLogOutFlowStats(
    _In_ const QUIC_PATHID* const PathID
    )
{
    if (!QuicTraceEventEnabled(ConnOutFlowStats)) {
        return;
    }

    QuicCongestionControlLogOutFlowStatus(&PathID->CongestionControl);
}

QUIC_INLINE
void
QuicPathIDLogInFlowStats(
    _In_ const QUIC_PATHID* const PathID
    )
{
    UNREFERENCED_PARAMETER(PathID);
    QuicTraceEvent(
        PathInFlowStats,
        "[conn][%p][pathid][%u] IN: BytesRecv=%llu",
        PathID->Connection,
        PathID->ID,
        PathID->Stats.Recv.TotalBytes);
}

QUIC_INLINE
void
QuicPathIDLogStatistics(
    _In_ const QUIC_PATHID* const PathID
    )
{
    UNREFERENCED_PARAMETER(PathID);

    QuicTraceEvent(
        PathStatsV3,
        "[conn][%p][pathid][%u] STATS: SRtt=%llu CongestionCount=%u PersistentCongestionCount=%u SendTotalBytes=%llu RecvTotalBytes=%llu CongestionWindow=%u Cc=%s EcnCongestionCount=%u",
        PathID->Connection,
        PathID->ID,
        PathID->Path->SmoothedRtt,
        PathID->Stats.Send.CongestionCount,
        PathID->Stats.Send.PersistentCongestionCount,
        PathID->Stats.Send.TotalBytes,
        PathID->Stats.Recv.TotalBytes,
        QuicCongestionControlGetCongestionWindow(&PathID->CongestionControl),
        PathID->CongestionControl.Name,
        PathID->Stats.Send.EcnCongestionCount);

    QuicTraceEvent(
        PathPacketStats,
        "[conn][%p][pathid][%u] STATS: SendTotalPackets=%llu SendSuspectedLostPackets=%llu SendSpuriousLostPackets=%llu RecvTotalPackets=%llu RecvReorderedPackets=%llu RecvDuplicatePackets=%llu RecvDecryptionFailures=%llu",
        PathID->Connection,
        PathID->ID,
        PathID->Stats.Send.TotalPackets,
        PathID->Stats.Send.SuspectedLostPackets,
        PathID->Stats.Send.SpuriousLostPackets,
        PathID->Stats.Recv.TotalPackets,
        PathID->Stats.Recv.ReorderedPackets,
        PathID->Stats.Recv.DuplicatePackets,
        PathID->Stats.Recv.DecryptionFailures);
}

QUIC_INLINE
BOOLEAN
QuicPathIDAddOutFlowBlockedReason(
    _In_ QUIC_PATHID* PathID,
    _In_ QUIC_FLOW_BLOCK_REASON Reason
    )
{
    CXPLAT_DBG_ASSERTMSG(
        (Reason & (Reason - 1)) == 0,
        "More than one reason is not allowed");
    if (!(PathID->OutFlowBlockedReasons & Reason)) {
        uint64_t Now = CxPlatTimeUs64();
        if (Reason & QUIC_FLOW_BLOCKED_PACING) {
            PathID->BlockedTimings.Pacing.LastStartTimeUs = Now;
        }
        if (Reason & QUIC_FLOW_BLOCKED_AMPLIFICATION_PROT) {
            PathID->BlockedTimings.AmplificationProt.LastStartTimeUs = Now;
        }
        if (Reason & QUIC_FLOW_BLOCKED_CONGESTION_CONTROL) {
            PathID->BlockedTimings.CongestionControl.LastStartTimeUs = Now;
        }

        PathID->OutFlowBlockedReasons |= Reason;
        QuicTraceEvent(
            PathOutFlowBlocked,
            "[conn][%p][pathid][%hhu] Send Blocked Flags: %hhu",
            PathID->Connection,
            PathID->ID,
            PathID->OutFlowBlockedReasons);
        return TRUE;
    }
    return FALSE;
}

QUIC_INLINE
BOOLEAN
QuicPathIDRemoveOutFlowBlockedReason(
    _In_ QUIC_PATHID* PathID,
    _In_ QUIC_FLOW_BLOCK_REASON Reason
    )
{
    if ((PathID->OutFlowBlockedReasons & Reason)) {
        uint64_t Now = CxPlatTimeUs64();
        if ((PathID->OutFlowBlockedReasons & QUIC_FLOW_BLOCKED_PACING) &&
            (Reason & QUIC_FLOW_BLOCKED_PACING)) {
            PathID->BlockedTimings.Pacing.CumulativeTimeUs +=
                CxPlatTimeDiff64(PathID->BlockedTimings.Pacing.LastStartTimeUs, Now);
            PathID->BlockedTimings.Pacing.LastStartTimeUs = 0;
        }
        if ((PathID->OutFlowBlockedReasons & QUIC_FLOW_BLOCKED_AMPLIFICATION_PROT) &&
            (Reason & QUIC_FLOW_BLOCKED_AMPLIFICATION_PROT)) {
            PathID->BlockedTimings.AmplificationProt.CumulativeTimeUs +=
                CxPlatTimeDiff64(PathID->BlockedTimings.AmplificationProt.LastStartTimeUs, Now);
            PathID->BlockedTimings.AmplificationProt.LastStartTimeUs = 0;
        }
        if ((PathID->OutFlowBlockedReasons & QUIC_FLOW_BLOCKED_CONGESTION_CONTROL) &&
            (Reason & QUIC_FLOW_BLOCKED_CONGESTION_CONTROL)) {
            PathID->BlockedTimings.CongestionControl.CumulativeTimeUs +=
                CxPlatTimeDiff64(PathID->BlockedTimings.CongestionControl.LastStartTimeUs, Now);
            PathID->BlockedTimings.CongestionControl.LastStartTimeUs = 0;
        }

        PathID->OutFlowBlockedReasons &= ~Reason;
        QuicTraceEvent(
            PathOutFlowBlocked,
            "[conn][%p][pathid][%hhu] Send Blocked Flags: %hhu",
            PathID->Connection,
            PathID->ID,
            PathID->OutFlowBlockedReasons);
        return TRUE;
    }
    return FALSE;
}

