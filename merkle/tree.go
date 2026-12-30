package merkle

import (
	"bytes"
	"crypto/sha256"
	"math/bits"
)

type Hash = [32]byte

func parent(a, b Hash) Hash {
	var pair [64]byte
	copy(pair[:], a[:])
	copy(pair[32:], b[:])
	return sha256.Sum256(pair[:])
}

func emptyRoots(empty []byte) (z [33]Hash) {
	z[0] = sha256.Sum256(empty)
	for i := 1; i < len(z); i++ {
		z[i] = parent(z[i-1], z[i-1])
	}
	return
}

// Tree is a persistent binary tree. Unallocated ranges share a nil node;
// modifications copy only the path from the changed leaf to the root.
type Tree struct{ root *node }
type node struct {
	left, right *node
	digest      Hash
	value       []byte
}

func (n *node) hash(d int, z *[33]Hash) Hash {
	if n == nil {
		return z[d]
	}
	return n.digest
}

func (n *node) children(i uint32, d int) (*node, *node) {
	if n == nil {
		return nil, nil
	}
	if i>>(d-1)&1 == 0 {
		return n.left, n.right
	}
	return n.right, n.left
}

func (n *node) put(i uint32, d int, value []byte, z *[33]Hash) *node {
	if d == 0 {
		h := sha256.Sum256(value)
		if h == z[0] {
			return nil
		}
		return &node{digest: h, value: bytes.Clone(value)}
	}
	a, b := n.children(i, d)
	a = a.put(i, d-1, value, z)
	if a == nil && b == nil {
		return nil
	}
	if i>>(d-1)&1 != 0 {
		a, b = b, a
	}
	return &node{left: a, right: b, digest: parent(a.hash(d-1, z), b.hash(d-1, z))}
}

// With restores a position in an already sized snapshot.
func (t Tree) With(i uint32, depth int, value []byte) Tree {
	z := emptyRoots(make([]byte, len(value)))
	return Tree{t.root.put(i, depth, value, &z)}
}

type State struct {
	Tree           Tree
	Count, Counter uint64
}

func (s State) depth() int           { return bits.Len64(s.Count - 1) }
func (p *Program) Root(s State) Hash { return s.Tree.root.hash(s.depth(), &p.zeros) }
func (p *Program) Leaf(s State, i uint32) []byte {
	n := s.Tree.root
	if uint64(i) >= s.Count {
		return bytes.Clone(p.empty)
	}
	for d := s.depth(); d > 0; d-- {
		n, _ = n.children(i, d)
	}
	if n == nil {
		return bytes.Clone(p.empty)
	}
	return bytes.Clone(n.value)
}

// update takes siblings before replacing the value. For the second update
// the starting root includes the first replacement.
func (p *Program) update(s *State, i uint32, v []byte) []byte {
	d := s.depth()
	if uint64(i) == s.Count {
		if s.Count == 1<<d {
			s.Tree.root = &node{left: s.Tree.root}
			d++
		}
		s.Count++
	}
	path := make([]byte, 32*d)
	n := s.Tree.root
	for h := d; h > 0; h-- {
		var other *node
		n, other = n.children(i, h)
		digest := other.hash(h-1, &p.zeros)
		copy(path[(h-1)*32:], digest[:])
	}
	s.Tree.root = s.Tree.root.put(i, d, v, &p.zeros)
	return path
}
