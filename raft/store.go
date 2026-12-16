package raft

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	hraft "github.com/hashicorp/raft"
	bolt "go.etcd.io/bbolt"
)

// boltStore keeps Raft's log and its stable values (the term, the vote) in a
// bbolt file: every write is synced to disk before Raft goes on.
type boltStore struct{ db *bolt.DB }

var (
	bucketLogs   = []byte("logs")
	bucketStable = []byte("stable")
	// errNotFound is what Raft expects of a stable value never set: it
	// compares the text.
	errNotFound = errors.New("not found")
)

func openBolt(path string) (*boltStore, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("%s: %w (is another member using it?)", path, err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketLogs, bucketStable} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &boltStore{db: db}, nil
}

func (s *boltStore) Close() error { return s.db.Close() }

func key(i uint64) []byte { return binary.BigEndian.AppendUint64(nil, i) }

func (s *boltStore) edge(last bool) (uint64, error) {
	var i uint64
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketLogs).Cursor()
		k, _ := c.First()
		if last {
			k, _ = c.Last()
		}
		if len(k) == 8 {
			i = binary.BigEndian.Uint64(k)
		}
		return nil
	})
	return i, err
}

func (s *boltStore) FirstIndex() (uint64, error) { return s.edge(false) }
func (s *boltStore) LastIndex() (uint64, error)  { return s.edge(true) }

func (s *boltStore) GetLog(index uint64, l *hraft.Log) error {
	return s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketLogs).Get(key(index))
		if v == nil {
			return hraft.ErrLogNotFound
		}
		return decodeLog(v, l)
	})
}

func (s *boltStore) StoreLog(l *hraft.Log) error { return s.StoreLogs([]*hraft.Log{l}) }

func (s *boltStore) StoreLogs(logs []*hraft.Log) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketLogs)
		for _, l := range logs {
			if err := b.Put(key(l.Index), encodeLog(l)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *boltStore) DeleteRange(lo, hi uint64) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketLogs).Cursor()
		for k, _ := c.Seek(key(lo)); k != nil && binary.BigEndian.Uint64(k) <= hi; k, _ = c.Next() {
			if err := c.Delete(); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *boltStore) Set(k, v []byte) error {
	return s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketStable).Put(k, v) })
}

func (s *boltStore) Get(k []byte) ([]byte, error) {
	var out []byte
	err := s.db.View(func(tx *bolt.Tx) error {
		if v := tx.Bucket(bucketStable).Get(k); v != nil {
			out = append([]byte(nil), v...)
		}
		return nil
	})
	if err == nil && out == nil {
		err = errNotFound
	}
	return out, err
}

func (s *boltStore) SetUint64(k []byte, v uint64) error { return s.Set(k, key(v)) }

func (s *boltStore) GetUint64(k []byte) (uint64, error) {
	v, err := s.Get(k)
	if err != nil {
		return 0, err
	}
	if len(v) != 8 {
		return 0, fmt.Errorf("raft: a stored value of %d bytes, not 8", len(v))
	}
	return binary.BigEndian.Uint64(v), nil
}

// A log entry on disk: a version byte, the index, the term, the type, when it
// was appended (Unix nanoseconds), then the data and the extensions, each
// after its length.
const logVersion = 1

func encodeLog(l *hraft.Log) []byte {
	b := make([]byte, 0, 1+8+8+1+8+2*binary.MaxVarintLen64+len(l.Data)+len(l.Extensions))
	b = append(b, logVersion)
	b = binary.BigEndian.AppendUint64(b, l.Index)
	b = binary.BigEndian.AppendUint64(b, l.Term)
	b = append(b, byte(l.Type))
	var at int64
	if !l.AppendedAt.IsZero() {
		at = l.AppendedAt.UnixNano()
	}
	b = binary.BigEndian.AppendUint64(b, uint64(at))
	b = binary.AppendUvarint(b, uint64(len(l.Data)))
	b = append(b, l.Data...)
	b = binary.AppendUvarint(b, uint64(len(l.Extensions)))
	return append(b, l.Extensions...)
}

var errBadLog = errors.New("raft: a damaged log entry on disk")

func decodeLog(b []byte, l *hraft.Log) error {
	if len(b) < 26 || b[0] != logVersion {
		return errBadLog
	}
	l.Index = binary.BigEndian.Uint64(b[1:9])
	l.Term = binary.BigEndian.Uint64(b[9:17])
	l.Type = hraft.LogType(b[17])
	l.AppendedAt = time.Time{}
	if at := int64(binary.BigEndian.Uint64(b[18:26])); at != 0 { //nolint:gosec // G115: UnixNano, written as its bits
		l.AppendedAt = time.Unix(0, at)
	}
	rest := b[26:]
	field := func() ([]byte, bool) {
		n, w := binary.Uvarint(rest)
		if w <= 0 || n > uint64(len(rest)-w) { //nolint:gosec // G115: not negative: Uvarint read w of rest's bytes
			return nil, false
		}
		v := append([]byte(nil), rest[w:w+int(n)]...) //nolint:gosec // G115: n fits in rest, checked above
		rest = rest[w+int(n):]                        //nolint:gosec // G115: n fits in rest, checked above
		return v, true
	}
	var ok bool
	if l.Data, ok = field(); !ok {
		return errBadLog
	}
	if l.Extensions, ok = field(); !ok || len(rest) != 0 {
		return errBadLog
	}
	if len(l.Data) == 0 {
		l.Data = nil
	}
	if len(l.Extensions) == 0 {
		l.Extensions = nil
	}
	return nil
}
