package processor

import (
	"time"

	"github.com/nycu-ucr/pfcp/pfcpType"
	smf_context "github.com/nycu-ucr/smf/internal/context"
)

// Graceful NR-DC secondary release (role swap v2).
//
// Phase 1 (Modify Indication without the DC leg while DC is active): the DC DL
// PDR is removed and the DC DL FAR is set to DROP with SNDEM, in one PFCP
// modification. The UPF drops the path from its DL set (its flows hash to the
// remaining path) and sends a GTP-U End Marker on it after the last data packet.
// The DC UL PDR/FAR stay, so uplink still in flight via the released node is
// delivered. The tunnel is parked in smContext.DCReleasingTunnel.
//
// Phase 2 (N2 SM info PDU_RES_NTY_REL from the AMF once the released node has
// answered its UE Context Release Command, or the fallback timer, or a new DC
// activation): the DC UL PDR/FAR and the DC DL FAR are removed.

const dcReleaseFallback = 3 * time.Second

func dcFwdAction() pfcpType.ApplyAction {
	return pfcpType.ApplyAction{Forw: true}
}

// dcReleasePhase1Rules parks smContext.DCTunnel and returns the PFCP rules of
// phase 1. Caller holds smContext.SMLock.
func dcReleasePhase1Rules(smContext *smf_context.SMContext) ([]*smf_context.PDR, []*smf_context.FAR) {
	var pdrs []*smf_context.PDR
	var fars []*smf_context.FAR
	for _, dataPath := range smContext.DCTunnel.DataPathPool {
		if !dataPath.Activated {
			continue
		}
		ANUPF := dataPath.FirstDPNode
		if ANUPF.DownLinkTunnel == nil {
			continue
		}
		DLPDR := ANUPF.DownLinkTunnel.PDR
		if DLPDR == nil || DLPDR.FAR == nil {
			continue
		}
		DLPDR.State = smf_context.RULE_REMOVE
		DLPDR.FAR.ApplyAction = pfcpType.ApplyAction{Drop: true}
		if DLPDR.FAR.ForwardingParameters != nil {
			DLPDR.FAR.ForwardingParameters.SendEndMarker = true
		}
		DLPDR.FAR.State = smf_context.RULE_UPDATE
		pdrs = append(pdrs, DLPDR)
		fars = append(fars, DLPDR.FAR)
	}
	smContext.DCReleasingTunnel = smContext.DCTunnel
	smContext.DCReleaseGen++
	return pdrs, fars
}

// dcReleasePhase2Rules returns the PFCP rules that finish a parked release and
// clears it. Caller holds smContext.SMLock.
func dcReleasePhase2Rules(smContext *smf_context.SMContext) ([]*smf_context.PDR, []*smf_context.FAR) {
	t := smContext.DCReleasingTunnel
	smContext.DCReleasingTunnel = nil
	if t == nil {
		return nil, nil
	}
	var pdrs []*smf_context.PDR
	var fars []*smf_context.FAR
	for _, dataPath := range t.DataPathPool {
		if !dataPath.Activated {
			continue
		}
		ANUPF := dataPath.FirstDPNode
		if ANUPF.UpLinkTunnel != nil && ANUPF.UpLinkTunnel.PDR != nil && ANUPF.UpLinkTunnel.PDR.FAR != nil {
			ul := ANUPF.UpLinkTunnel.PDR
			ul.State = smf_context.RULE_REMOVE
			ul.FAR.State = smf_context.RULE_REMOVE
			pdrs = append(pdrs, ul)
			fars = append(fars, ul.FAR)
		}
		if ANUPF.DownLinkTunnel != nil && ANUPF.DownLinkTunnel.PDR != nil && ANUPF.DownLinkTunnel.PDR.FAR != nil {
			dlFar := ANUPF.DownLinkTunnel.PDR.FAR
			dlFar.State = smf_context.RULE_REMOVE
			fars = append(fars, dlFar)
		}
	}
	return pdrs, fars
}

// finishDcReleaseNow sends phase 2 of a parked release on its own PFCP
// modification. Used before a new DC activation (the new DC UL PDR reuses the
// session's split UL TEID) and by the fallback timer. Caller holds SMLock.
func (p *Processor) finishDcReleaseNow(smContext *smf_context.SMContext, why string) {
	if smContext.DCReleasingTunnel == nil {
		return
	}
	pdrs, fars := dcReleasePhase2Rules(smContext)
	if len(pdrs)+len(fars) == 0 {
		return
	}
	smContext.Log.Infof("NR-DC release phase 2 (%s): removing %d PDR / %d FAR of the released DC tunnel",
		why, len(pdrs), len(fars))
	if st := p.updateAnUpfPfcpSession(smContext, pdrs, fars, nil, nil, nil); st != smf_context.SessionUpdateSuccess {
		smContext.Log.Warnf("NR-DC release phase 2 (%s): PFCP status %v", why, st)
	}
}

// scheduleDcReleaseFallback runs phase 2 if no completion arrives in time.
func (p *Processor) scheduleDcReleaseFallback(smContext *smf_context.SMContext) {
	gen := smContext.DCReleaseGen
	time.AfterFunc(dcReleaseFallback, func() {
		smContext.SMLock.Lock()
		defer smContext.SMLock.Unlock()
		if smContext.DCReleaseGen != gen || smContext.DCReleasingTunnel == nil {
			return
		}
		if !smContext.CheckState(smf_context.Active) || smContext.Tunnel == nil ||
			smContext.Tunnel.DataPathPool.GetDefaultPath() == nil {
			// session released or busy: the PFCP session deletion covers it
			smContext.DCReleasingTunnel = nil
			return
		}
		smContext.Log.Warnf("NR-DC release: no completion within %v, finishing without it", dcReleaseFallback)
		p.finishDcReleaseNow(smContext, "fallback timer")
	})
}

// dcActivationRules installs the PCC rules on smContext.DCTunnel (whose AN
// information is already set) and returns the PFCP rules that create it.
// Caller holds SMLock.
func dcActivationRules(smContext *smf_context.SMContext) ([]*smf_context.PDR, []*smf_context.FAR, error) {
	if err := smContext.ApplyDcPccRulesOnDcTunnel(); err != nil {
		return nil, nil, err
	}
	var pdrs []*smf_context.PDR
	var fars []*smf_context.FAR
	for _, dataPath := range smContext.DCTunnel.DataPathPool {
		if !dataPath.Activated {
			continue
		}
		ANUPF := dataPath.FirstDPNode
		ULPDR := ANUPF.UpLinkTunnel.PDR
		DLPDR := ANUPF.DownLinkTunnel.PDR
		ULPDR.FAR.ApplyAction = dcFwdAction()
		DLPDR.FAR.ApplyAction = dcFwdAction()
		DLPDR.State = smf_context.RULE_INITIAL
		DLPDR.FAR.State = smf_context.RULE_INITIAL
		ULPDR.State = smf_context.RULE_INITIAL
		ULPDR.FAR.State = smf_context.RULE_INITIAL
		pdrs = append(pdrs, DLPDR, ULPDR)
		fars = append(fars, DLPDR.FAR, ULPDR.FAR)
	}
	// remove the rules for specified QoS traffic on the primary tunnel
	for _, dataPath := range smContext.Tunnel.DataPathPool {
		if dataPath.Activated {
			DLPDR := dataPath.FirstDPNode.DownLinkTunnel.PDR
			if DLPDR.Precedence == 255 {
				continue
			}
			DLPDR.State = smf_context.RULE_REMOVE
			DLPDR.FAR.State = smf_context.RULE_REMOVE
			pdrs = append(pdrs, DLPDR)
			fars = append(fars, DLPDR.FAR)
		}
	}
	return pdrs, fars, nil
}

// undoDcReleasePhase1 restores the DC tunnel when the phase-1 PFCP
// modification failed: the UPF state is unknown, so the leg is kept as the
// active DC tunnel (forwarding) and the fallback timer is cancelled.
func undoDcReleasePhase1(smContext *smf_context.SMContext) {
	t := smContext.DCReleasingTunnel
	if t == nil {
		return
	}
	smContext.DCReleasingTunnel = nil
	smContext.DCReleaseGen++
	for _, dataPath := range t.DataPathPool {
		if dataPath.Activated && dataPath.FirstDPNode.DownLinkTunnel != nil {
			if dl := dataPath.FirstDPNode.DownLinkTunnel.PDR; dl != nil && dl.FAR != nil {
				// Phase 1 marked the PDR for removal and the FAR for an
				// End-Marker update; a later modification must not replay
				// that. Mark both as updates of an existing, forwarding rule.
				dl.State = smf_context.RULE_UPDATE
				dl.FAR.State = smf_context.RULE_UPDATE
				dl.FAR.ApplyAction = dcFwdAction()
				if dl.FAR.ForwardingParameters != nil {
					dl.FAR.ForwardingParameters.SendEndMarker = false
				}
			}
		}
	}
	// Phase 1 re-installed the primary's QoS-specific DL PDRs: revert them.
	for _, dataPath := range smContext.Tunnel.DataPathPool {
		if dataPath.Activated && dataPath.FirstDPNode.DownLinkTunnel != nil {
			if dl := dataPath.FirstDPNode.DownLinkTunnel.PDR; dl != nil && dl.Precedence != 255 {
				dl.State = smf_context.RULE_REMOVE
				if dl.FAR != nil {
					dl.FAR.State = smf_context.RULE_REMOVE
				}
			}
		}
	}
	smContext.DCTunnel = t
	smContext.NrdcIndicator = true
	// The UPF may have applied part of the message (upf_c applies IEs one by
	// one): its DL path for the leg may already be gone. The next DC-related
	// modification (release retry or PathSwitch) re-sends the DC DL rules.
	smContext.Log.Warnln("NR-DC release phase 1: PFCP modification failed, DC tunnel kept (UPF state may be partial)")
}
