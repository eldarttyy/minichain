// Package tendermint runs the Tendermint BFT consensus protocol, following
// Algorithm 1 of "The latest gossip on BFT consensus" (Buchman, Kwon,
// Milosevic, 2018).
//
// Each height runs in rounds. In a round the round's proposer proposes a
// block; validators prevote for it (or nil); if more than 2/3 of voting
// power prevotes the same block (a "polka"), validators lock on it and
// precommit it; more than 2/3 of precommits commits the block. Timeouts move
// a stuck round forward, and the next round has a different proposer.
//
// Safety (no two different blocks committed at one height) holds with
// fewer than 1/3 faulty voting power whatever the network does, because
// two 2/3 quorums always share an honest validator, and locking stops that
// validator from voting for a second block. Liveness needs more than 2/3
// online and messages eventually delivered.
package tendermint

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"

	"minichain/consensus"
	"minichain/core"
)

// Backend is what the protocol needs from the node.
type Backend interface {
	Head() *core.Block
	BuildProposal(parent *core.Block) (*core.Block, error)
	ValidateProposal(b *core.Block) error
	Commit(b *core.Block) error // b carries its Commit; already-known blocks return nil
	Broadcast(m *consensus.Message)
}

type step int

const (
	stepNewHeight step = iota // waiting out the commit pause
	stepPropose
	stepPrevote
	stepPrecommit
)

func (s step) String() string {
	return [...]string{"new-height", "propose", "prevote", "precommit"}[s]
}

type timeoutKind int

const (
	tStart timeoutKind = iota
	tPropose
	tPrevote
	tPrecommit
)

type timeout struct {
	kind          timeoutKind
	height, round uint64
}

// Status is a snapshot for the API and tests.
type Status struct {
	Height uint64 `json:"height"`
	Round  uint64 `json:"round"`
	Step   string `json:"step"`
	Locked bool   `json:"locked"`
}

type voteSet struct {
	byVal map[string]*consensus.Vote
	power map[core.Hash]uint64
	sum   uint64
}

func newVoteSet() *voteSet {
	return &voteSet{byVal: map[string]*consensus.Vote{}, power: map[core.Hash]uint64{}}
}

// add counts v once per validator. A second, different vote from the same
// validator is equivocation: it is returned and not counted.
func (s *voteSet) add(v *consensus.Vote, pw uint64) (conflict *consensus.Vote) {
	if old := s.byVal[string(v.Validator)]; old != nil {
		if old.BlockHash != v.BlockHash {
			return old
		}
		return nil
	}
	s.byVal[string(v.Validator)] = v
	s.power[v.BlockHash] += pw
	s.sum += pw
	return nil
}

type Machine struct {
	eng *consensus.BFT
	be  Backend
	log *log.Logger

	timeoutBase time.Duration
	commitWait  time.Duration

	inbox    chan *consensus.Message
	headSig  chan struct{}
	timeouts chan timeout
	ctx      context.Context

	// State for the current height. Only the Run goroutine touches it.
	height, round uint64
	step          step
	lockedRound   int64
	lockedBlock   *core.Block
	validRound    int64
	validBlock    *core.Block
	proposals     map[uint64]*consensus.Proposal
	prevotes      map[uint64]*voteSet
	precommits    map[uint64]*voteSet
	senders       map[uint64]map[string]uint64 // round -> validator -> power
	fired         map[string]bool
	validity      map[core.Hash]bool
	future        []*consensus.Message
	own           []*consensus.Message

	statusMu sync.Mutex
	status   Status
}

func New(eng *consensus.BFT, be Backend, logger *log.Logger) *Machine {
	g := eng.Genesis()
	return &Machine{
		eng: eng, be: be, log: logger,
		timeoutBase: time.Duration(g.Timeout()) * time.Millisecond,
		commitWait:  time.Duration(g.CommitWait()) * time.Millisecond,
		inbox:       make(chan *consensus.Message, 4096),
		headSig:     make(chan struct{}, 1),
		timeouts:    make(chan timeout, 64),
	}
}

// Deliver hands over a message from the network. If the inbox is full the
// message is dropped; rebroadcasts make up for it.
func (m *Machine) Deliver(msg *consensus.Message) {
	select {
	case m.inbox <- msg:
	default:
	}
}

// HeadChanged tells the machine the chain advanced (for example a committed
// block arrived by sync), so it can move to the next height.
func (m *Machine) HeadChanged() {
	select {
	case m.headSig <- struct{}{}:
	default:
	}
}

func (m *Machine) Status() Status {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	return m.status
}

func (m *Machine) Run(ctx context.Context) {
	m.ctx = ctx
	m.newHeight()
	tick := time.NewTicker(m.timeoutBase)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-m.inbox:
			m.handle(msg)
		case <-m.headSig:
			if m.be.Head().Header.Height >= m.height {
				m.newHeight()
			}
		case t := <-m.timeouts:
			m.onTimeout(t)
		case <-tick.C:
			for _, msg := range m.own { // gossip may have lost them; peers dedupe
				m.be.Broadcast(msg)
			}
		}
		m.statusMu.Lock()
		m.status = Status{Height: m.height, Round: m.round, Step: m.step.String(), Locked: m.lockedRound >= 0}
		m.statusMu.Unlock()
	}
}

func (m *Machine) newHeight() {
	m.height = m.be.Head().Header.Height + 1
	m.round, m.step = 0, stepNewHeight
	m.lockedRound, m.lockedBlock = -1, nil
	m.validRound, m.validBlock = -1, nil
	m.proposals = map[uint64]*consensus.Proposal{}
	m.prevotes = map[uint64]*voteSet{}
	m.precommits = map[uint64]*voteSet{}
	m.senders = map[uint64]map[string]uint64{}
	m.fired = map[string]bool{}
	m.validity = map[core.Hash]bool{}
	m.own = nil
	m.schedule(tStart, 0)
	fut := m.future
	m.future = nil
	for _, msg := range fut {
		if h, _, _ := hrs(msg); h == m.height {
			m.record(msg)
		} else if h > m.height {
			m.future = append(m.future, msg)
		}
	}
}

func hrs(msg *consensus.Message) (height, round uint64, sender []byte) {
	if msg.Proposal != nil {
		return msg.Proposal.Height, msg.Proposal.Round, msg.Proposal.Validator
	}
	return msg.Vote.Height, msg.Vote.Round, msg.Vote.Validator
}

func (m *Machine) handle(msg *consensus.Message) {
	if m.eng.VerifyMessage(msg) != nil {
		return
	}
	h, _, _ := hrs(msg)
	if h < m.height {
		return
	}
	if h > m.height {
		if h <= m.height+2 && len(m.future) < 4096 {
			m.future = append(m.future, msg)
		}
		return
	}
	m.record(msg)
	m.check()
}

func (m *Machine) votes(typ uint8, r uint64) *voteSet {
	mp := m.prevotes
	if typ == core.VotePrecommit {
		mp = m.precommits
	}
	s := mp[r]
	if s == nil {
		s = newVoteSet()
		mp[r] = s
	}
	return s
}

func (m *Machine) record(msg *consensus.Message) {
	_, r, sender := hrs(msg)
	if p := msg.Proposal; p != nil {
		if _, ok := m.proposals[r]; !ok {
			m.proposals[r] = p
		}
	}
	if v := msg.Vote; v != nil {
		if old := m.votes(v.Type, r).add(v, m.eng.Power(v.Validator)); old != nil {
			m.log.Printf("EQUIVOCATION: validator %x sent two %s votes at height %d round %d",
				v.Validator[:4], voteName(v.Type), v.Height, v.Round)
		}
	}
	if m.senders[r] == nil {
		m.senders[r] = map[string]uint64{}
	}
	m.senders[r][string(sender)] = m.eng.Power(sender)
}

func voteName(t uint8) string {
	if t == core.VotePrevote {
		return "prevote"
	}
	return "precommit"
}

// check applies the protocol's "upon" rules until nothing changes.
func (m *Machine) check() {
	for i := 0; i < 32; i++ {
		before := [3]uint64{m.height, m.round, uint64(m.step)}
		m.checkOnce()
		if before == [3]uint64{m.height, m.round, uint64(m.step)} {
			return
		}
	}
}

func (m *Machine) first(name string, r uint64) bool {
	k := fmt.Sprintf("%s/%d", name, r)
	if m.fired[k] {
		return false
	}
	m.fired[k] = true
	return true
}

func (m *Machine) checkOnce() {
	if m.step == stepNewHeight {
		return
	}
	// Commit: +2/3 precommits for a block in any round.
	rounds := make([]uint64, 0, len(m.precommits))
	for r := range m.precommits {
		rounds = append(rounds, r)
	}
	sort.Slice(rounds, func(i, j int) bool { return rounds[i] < rounds[j] })
	for _, r := range rounds {
		ps := m.precommits[r]
		for hash, pw := range ps.power {
			if hash.IsZero() || !m.eng.TwoThirds(pw) {
				continue
			}
			if b := m.blockByHash(hash); b != nil && m.isValid(b) {
				m.commit(b, r, ps)
				return
			}
		}
	}
	// Round skip: +1/3 of voting power is already in a later round.
	for r, snd := range m.senders {
		if r <= m.round {
			continue
		}
		var pw uint64
		for _, p := range snd {
			pw += p
		}
		if m.eng.OneThird(pw) {
			m.startRound(r)
			return
		}
	}

	r := m.round
	p := m.proposals[r]
	var ph core.Hash
	if p != nil {
		ph = p.Block.Hash()
	}
	pv := m.votes(core.VotePrevote, r)

	// Prevote on the proposal. A validator locked on another block prevotes
	// nil, unless a newer polka (POLRound >= lockedRound) justifies the switch.
	if m.step == stepPropose && p != nil {
		if p.POLRound < 0 {
			if m.isValid(p.Block) && (m.lockedRound == -1 || m.lockedBlock.Hash() == ph) {
				m.prevote(ph)
			} else {
				m.prevote(core.Hash{})
			}
			return
		}
		if m.eng.TwoThirds(m.votes(core.VotePrevote, uint64(p.POLRound)).power[ph]) {
			if m.isValid(p.Block) && (m.lockedRound <= p.POLRound || m.lockedBlock.Hash() == ph) {
				m.prevote(ph)
			} else {
				m.prevote(core.Hash{})
			}
			return
		}
	}
	// +2/3 prevotes for anything: start the prevote timeout.
	if m.step == stepPrevote && m.eng.TwoThirds(pv.sum) && m.first("prevote-timeout", r) {
		m.schedule(tPrevote, r)
	}
	// Polka for the proposal: lock on it and precommit.
	if m.step >= stepPrevote && p != nil && m.eng.TwoThirds(pv.power[ph]) && m.isValid(p.Block) && m.first("polka", r) {
		if m.step == stepPrevote {
			m.lockedBlock, m.lockedRound = p.Block, int64(r)
			m.precommit(ph)
		}
		m.validBlock, m.validRound = p.Block, int64(r)
	}
	// Polka for nil: precommit nil.
	if m.step == stepPrevote && m.eng.TwoThirds(pv.power[core.Hash{}]) {
		m.precommit(core.Hash{})
	}
	// +2/3 precommits for anything: start the precommit timeout.
	if m.eng.TwoThirds(m.votes(core.VotePrecommit, r).sum) && m.first("precommit-timeout", r) {
		m.schedule(tPrecommit, r)
	}
}

func (m *Machine) blockByHash(h core.Hash) *core.Block {
	for _, p := range m.proposals {
		if p.Block.Hash() == h {
			return p.Block
		}
	}
	return nil
}

func (m *Machine) isValid(b *core.Block) bool {
	h := b.Hash()
	if v, ok := m.validity[h]; ok {
		return v
	}
	err := m.be.ValidateProposal(b)
	if err != nil {
		m.log.Printf("invalid proposal %s at height %d: %v", h.Short(), m.height, err)
	}
	m.validity[h] = err == nil
	return err == nil
}

func (m *Machine) startRound(r uint64) {
	m.round, m.step = r, stepPropose
	if r > 0 {
		m.log.Printf("height %d: round %d (proposer %x)", m.height, r, m.eng.Proposer(m.height, r)[:4])
	}
	if bytes.Equal(m.eng.Proposer(m.height, r), m.eng.PubKey()) {
		blk, pol := m.validBlock, m.validRound
		if blk == nil {
			var err error
			blk, err = m.be.BuildProposal(m.be.Head())
			pol = -1
			if err != nil {
				m.log.Printf("build proposal: %v", err)
				m.schedule(tPropose, r)
				return
			}
		}
		p := &consensus.Proposal{Height: m.height, Round: r, POLRound: pol, Block: blk}
		m.eng.SignProposal(p)
		m.send(&consensus.Message{Proposal: p})
	}
	m.schedule(tPropose, r)
}

func (m *Machine) prevote(h core.Hash) {
	m.step = stepPrevote
	m.vote(core.VotePrevote, h)
}

func (m *Machine) precommit(h core.Hash) {
	m.step = stepPrecommit
	m.vote(core.VotePrecommit, h)
}

func (m *Machine) vote(typ uint8, h core.Hash) {
	v := &consensus.Vote{Type: typ, Height: m.height, Round: m.round, BlockHash: h}
	m.eng.SignVote(v)
	m.send(&consensus.Message{Vote: v})
}

func (m *Machine) send(msg *consensus.Message) {
	m.own = append(m.own, msg)
	m.record(msg)
	m.be.Broadcast(msg)
}

func (m *Machine) commit(b *core.Block, r uint64, ps *voteSet) {
	hash := b.Hash()
	c := &core.Commit{Height: m.height, Round: r, BlockHash: hash}
	var power uint64
	for _, v := range ps.byVal {
		if v.BlockHash == hash {
			c.Sigs = append(c.Sigs, core.CommitSig{Validator: v.Validator, Sig: v.Sig})
			power += m.eng.Power(v.Validator)
		}
	}
	sort.Slice(c.Sigs, func(i, j int) bool { return bytes.Compare(c.Sigs[i].Validator, c.Sigs[j].Validator) < 0 })
	nb := *b
	nb.Header.Commit = c
	if err := m.be.Commit(&nb); err != nil {
		m.log.Printf("commit of height %d failed: %v", m.height, err)
	} else {
		m.log.Printf("COMMIT height %d round %d: block %s, %d txs, %d/%d voting power signed",
			m.height, r, hash.Short(), len(b.Txs), power, m.eng.TotalPower())
	}
	m.newHeight()
}

func (m *Machine) onTimeout(t timeout) {
	if t.height != m.height {
		return
	}
	switch t.kind {
	case tStart:
		if m.step == stepNewHeight {
			m.startRound(0)
		}
	case tPropose:
		if t.round == m.round && m.step == stepPropose {
			m.prevote(core.Hash{}) // no valid proposal in time
		}
	case tPrevote:
		if t.round == m.round && m.step == stepPrevote {
			m.precommit(core.Hash{})
		}
	case tPrecommit:
		if t.round == m.round {
			m.startRound(t.round + 1)
		}
	}
	m.check()
}

// schedule fires a timeout later. Step timeouts grow with the round so that
// they eventually exceed the real network delay.
func (m *Machine) schedule(kind timeoutKind, r uint64) {
	d := m.commitWait
	if kind != tStart {
		d = m.timeoutBase + m.timeoutBase*time.Duration(r)/2
	}
	t := timeout{kind: kind, height: m.height, round: r}
	ctx := m.ctx
	time.AfterFunc(d, func() {
		select {
		case m.timeouts <- t:
		case <-ctx.Done():
		}
	})
}
