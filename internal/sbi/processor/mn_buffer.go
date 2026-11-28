package processor

import (
	"time"

	"github.com/nycu-ucr/pfcp/pfcpType"
	smf_context "github.com/nycu-ucr/smf/internal/context"
)

// UPF buffering for the MN handover (experiment, branch feat/mnho-upf-buffer).
//
// N2 SM info PDU_RES_NTY from the source (master) gNB whose transfer carries
// every QoS flow "not-fulfilled" in the notify list AND in the released list
// (cause radioNetwork handover-desirable-for-radio-reason) asks the SMF to
// hold the MN-leg DL at the UPF for the handover execution:
//   - the primary DL FAR becomes BUFF + SNDEM with its outer header kept. The
//     UPF keeps the MN path in the DL path set and buffers the flows hashed to
//     it (SN-leg flows keep forwarding), and sends an End Marker to the source
//     gNB after the last packet;
//   - the target's PathSwitch sets FORW with the target's tunnel (no second
//     End Marker); the UPF drains the buffer to the target, in order;
//   - "fulfilled" while buffering: abort, FORW to the same outer header (the
//     buffer drains to the source);
//   - no PathSwitch within mnBufferRestoreAfter: FORW to the source again.

const mnBufferRestoreAfter = 1 * time.Second

// upfBufferRules returns the FAR updates that start buffering, or a reason to
// refuse. Caller holds SMLock.
func upfBufferRules(smContext *smf_context.SMContext) ([]*smf_context.FAR, string) {
	switch {
	case smContext.MNBridged:
		return nil, "the SN bridge is up"
	case smContext.MNBuffered:
		return nil, "already buffering"
	case smContext.DCReleasingTunnel != nil:
		return nil, "a DC release is in progress"
	}
	_, fars := primaryDlRules(smContext)
	if len(fars) == 0 {
		return nil, "no primary DL FAR"
	}
	for _, far := range fars {
		if !far.ApplyAction.Forw {
			return nil, "primary DL FAR not forwarding"
		}
	}
	for _, far := range fars {
		far.ApplyAction = pfcpType.ApplyAction{Buff: true}
		far.ForwardingParameters.SendEndMarker = true
		far.State = smf_context.RULE_UPDATE
	}
	smContext.MNBuffered = true
	smContext.MNBufferGen++
	return fars, ""
}

// upfBufferForwardFars sets the primary DL FARs back to FORW to the outer
// header they have (abort, undo, timeout) without an End Marker and clears
// the buffering state. Caller holds SMLock.
func upfBufferForwardFars(smContext *smf_context.SMContext) []*smf_context.FAR {
	_, fars := primaryDlRules(smContext)
	for _, far := range fars {
		far.ApplyAction = pfcpType.ApplyAction{Forw: true}
		far.ForwardingParameters.SendEndMarker = false
		far.State = smf_context.RULE_UPDATE
	}
	smContext.MNBuffered = false
	smContext.MNBufferGen++
	return fars
}

// scheduleMnBufferRestore ends a buffer that outlives a normal handover: the
// MN flows forward to the source again (the next PathSwitch moves them).
func (p *Processor) scheduleMnBufferRestore(smContext *smf_context.SMContext) {
	gen := smContext.MNBufferGen
	time.AfterFunc(mnBufferRestoreAfter, func() {
		smContext.SMLock.Lock()
		defer smContext.SMLock.Unlock()
		if !smContext.MNBuffered || smContext.MNBufferGen != gen {
			return
		}
		if !smContext.CheckState(smf_context.Active) {
			smContext.Log.Warnf("UPF buffer: no PathSwitch within %v and the session is busy; left to the next update",
				mnBufferRestoreAfter)
			return
		}
		fars := upfBufferForwardFars(smContext)
		smContext.Log.Warnf("UPF buffer: no PathSwitch within %v, primary DL FAR FORW to the source again",
			mnBufferRestoreAfter)
		if st := p.updateAnUpfPfcpSession(smContext, nil, fars, nil, nil, nil); st != smf_context.SessionUpdateSuccess {
			smContext.Log.Warnf("UPF buffer restore: PFCP status %v", st)
		}
	})
}
