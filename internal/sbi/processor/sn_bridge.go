package processor

import (
	"fmt"
	"time"

	"github.com/free5gc/aper"
	"github.com/free5gc/ngap/ngapType"
	"github.com/nycu-ucr/pfcp/pfcpType"
	smf_context "github.com/nycu-ucr/smf/internal/context"
)

// SN bridge for the MN handover (experiment, branch feat/mnho-sn-bridge).
//
// N2 SM info PDU_RES_NTY (PDU Session Resource Notify from the master gNB):
//   - every QoS flow "not-fulfilled" while NR-DC is active: redirect. The
//     primary DL FAR becomes DROP + SNDEM with its outer header kept. The UPF
//     removes the MN path from the session's DL path set, so the MN-slot flows
//     hash to the DC (N3IWF) path, and sends an End Marker to the source gNB
//     after the last packet.
//   - "fulfilled" while bridged: abort, FORW to the same outer header.
// The target's PathSwitch while bridged sets FORW with the target's tunnel
// (no End Marker: the old path is already gone): the flows return to the MN
// leg in the free slot.

const mnBridgeWarnAfter = 5 * time.Second

type notifyKind int

const (
	notifyOther notifyKind = iota
	notifyAllNotFulfilled
	notifyAllFulfilled
	notifyBuffer // not-fulfilled + released list: UPF buffering (mn_buffer.go)
)

func classifyNotifyTransfer(raw []byte) (notifyKind, error) {
	var tr ngapType.PDUSessionResourceNotifyTransfer
	if err := aper.UnmarshalWithParams(raw, &tr, "valueExt"); err != nil {
		return notifyOther, fmt.Errorf("decode PDUSessionResourceNotifyTransfer: %v", err)
	}
	if tr.QosFlowNotifyList == nil || len(tr.QosFlowNotifyList.List) == 0 {
		return notifyOther, nil
	}
	notFul, ful := 0, 0
	for _, it := range tr.QosFlowNotifyList.List {
		switch it.NotificationCause.Value {
		case ngapType.NotificationCausePresentNotFulfilled:
			notFul++
		case ngapType.NotificationCausePresentFulfilled:
			ful++
		}
	}
	switch n := len(tr.QosFlowNotifyList.List); {
	case notFul == n && tr.QosFlowReleasedList != nil && len(tr.QosFlowReleasedList.List) > 0:
		return notifyBuffer, nil
	case notFul == n:
		return notifyAllNotFulfilled, nil
	case ful == n:
		return notifyAllFulfilled, nil
	}
	return notifyOther, nil
}

// primaryDlFars returns the activated primary DL PDRs and their FARs.
func primaryDlRules(smContext *smf_context.SMContext) ([]*smf_context.PDR, []*smf_context.FAR) {
	var pdrs []*smf_context.PDR
	var fars []*smf_context.FAR
	if smContext.Tunnel == nil {
		return nil, nil
	}
	for _, dataPath := range smContext.Tunnel.DataPathPool {
		if !dataPath.Activated || dataPath.FirstDPNode.DownLinkTunnel == nil {
			continue
		}
		dl := dataPath.FirstDPNode.DownLinkTunnel.PDR
		if dl == nil || dl.FAR == nil || dl.FAR.ForwardingParameters == nil ||
			dl.FAR.ForwardingParameters.OuterHeaderCreation == nil {
			continue
		}
		pdrs = append(pdrs, dl)
		fars = append(fars, dl.FAR)
	}
	return pdrs, fars
}

// snBridgeRedirectRules returns the FAR updates of the redirect, or a reason
// to refuse it. Caller holds SMLock.
func snBridgeRedirectRules(smContext *smf_context.SMContext) ([]*smf_context.FAR, string) {
	switch {
	case !smContext.NrdcIndicator || smContext.DCTunnel == nil || len(smContext.DCTunnel.DataPathPool) == 0:
		return nil, "NR-DC not active"
	case smContext.DCReleasingTunnel != nil:
		return nil, "a DC release is in progress"
	case smContext.MNBridged:
		return nil, "already bridged"
	}
	_, fars := primaryDlRules(smContext)
	if len(fars) == 0 {
		return nil, "no primary DL FAR"
	}
	for _, far := range fars {
		far.ApplyAction = pfcpType.ApplyAction{Drop: true}
		far.ForwardingParameters.SendEndMarker = true
		far.State = smf_context.RULE_UPDATE
	}
	smContext.MNBridged = true
	smContext.MNBridgeGen++
	return fars, ""
}

// snBridgeForwardFars sets the primary DL FARs back to FORW (abort, undo or
// the PathSwitch return) without an End Marker. Clears the bridge. Caller
// holds SMLock.
func snBridgeForwardFars(smContext *smf_context.SMContext) []*smf_context.FAR {
	_, fars := primaryDlRules(smContext)
	for _, far := range fars {
		far.ApplyAction = pfcpType.ApplyAction{Forw: true}
		far.ForwardingParameters.SendEndMarker = false
		far.State = smf_context.RULE_UPDATE
	}
	smContext.MNBridged = false
	smContext.MNBridgeGen++
	return fars
}

// scheduleMnBridgeWarn logs a bridge that outlives a normal handover. The
// flows stay on the SN leg: re-pointing to a source that may have lost the UE
// would drop them; the next PathSwitch or "fulfilled" ends the bridge.
func (p *Processor) scheduleMnBridgeWarn(smContext *smf_context.SMContext) {
	gen := smContext.MNBridgeGen
	time.AfterFunc(mnBridgeWarnAfter, func() {
		smContext.SMLock.Lock()
		defer smContext.SMLock.Unlock()
		if smContext.MNBridged && smContext.MNBridgeGen == gen {
			smContext.Log.Warnf("SN bridge: no PathSwitch within %v; MN flows stay on the SN leg", mnBridgeWarnAfter)
		}
	})
}
