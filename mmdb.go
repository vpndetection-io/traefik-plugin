package vpndetection

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"os"
	"strconv"
	"sync"
)

// The MMDB format: https://maxmind.github.io/MaxMind-DB/. A file is a binary tree whose leaves point into a section of
// records, then a map that describes the file.

const (
	metadataMarker = "\xab\xcd\xefMaxMind.com"
	// maxMetadata is how far from the end of a file its description can start.
	maxMetadata = 128 << 10
	separator   = 16
	maxDepth    = 16
	// window is how much is read of a record at once: most are shorter.
	window = 256
	// maxDecoded is how many decoded records a file keeps. Addresses share them: one for each country, or network.
	maxDecoded = 5000
)

const (
	typePointer = 1
	typeString  = 2
	typeDouble  = 3
	typeBytes   = 4
	typeUint16  = 5
	typeUint32  = 6
	typeMap     = 7
	typeInt32   = 8
	typeUint64  = 9
	typeUint128 = 10
	typeArray   = 11
	typeBool    = 14
	typeFloat   = 15
)

var errCorrupt = errors.New("not an MMDB file, or one cut short")

// mmdb reads one file where it lies, a few bytes at a time, so that a large one costs no memory of its own.
type mmdb struct {
	file       *os.File
	kind       string
	nodes      int64
	nodeSize   int64
	recordBits int
	ipv6       bool
	records    int64
	end        int64
	// ipv4 is the node the IPv4 addresses start from in an IPv6 tree.
	ipv4 int64

	mu      sync.Mutex
	decoded map[int64]map[string]string
}

func openMMDB(path string) (*mmdb, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	db, err := readMMDB(file)
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	return db, nil
}

func readMMDB(file *os.File) (*mmdb, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	size := info.Size()
	tail := int64(maxMetadata)
	if tail > size {
		tail = size
	}
	last := make([]byte, tail)
	if _, err := file.ReadAt(last, size-tail); err != nil {
		return nil, errCorrupt
	}
	at := bytes.LastIndex(last, []byte(metadataMarker))
	if at < 0 {
		return nil, errCorrupt
	}
	described := &section{file: file, base: size - tail + int64(at+len(metadataMarker)), end: size}
	fields, err := described.fields(0)
	if err != nil {
		return nil, errCorrupt
	}
	nodes, _ := strconv.ParseInt(fields["node_count"], 10, 64)
	bits, _ := strconv.Atoi(fields["record_size"])
	if nodes < 1 || (bits != 24 && bits != 28 && bits != 32) {
		return nil, errCorrupt
	}
	db := &mmdb{
		file:       file,
		kind:       fields["database_type"],
		nodes:      nodes,
		nodeSize:   int64(bits) / 4,
		recordBits: bits,
		ipv6:       fields["ip_version"] == "6",
		end:        size - tail + int64(at),
		decoded:    map[int64]map[string]string{},
	}
	db.records = nodes*db.nodeSize + separator
	if db.records > db.end {
		return nil, errCorrupt
	}
	if db.ipv6 {
		for i := 0; i < 96 && db.ipv4 < nodes; i++ {
			if db.ipv4, err = db.child(db.ipv4, 0); err != nil {
				return nil, errCorrupt
			}
		}
	}
	return db, nil
}

// lookup is the record of the range that holds an address, or nil where the file holds none. It is shared, so it is
// only ever read.
func (db *mmdb) lookup(ip net.IP) (map[string]string, error) {
	node := int64(0)
	if four := ip.To4(); four != nil {
		ip = four
		node = db.ipv4
	} else if !db.ipv6 {
		return nil, nil
	}
	for i := 0; i < len(ip)*8 && node < db.nodes; i++ {
		var err error
		if node, err = db.child(node, int(ip[i/8]>>(7-uint(i%8)))&1); err != nil {
			return nil, err
		}
	}
	if node <= db.nodes {
		return nil, nil
	}
	db.mu.Lock()
	found, ok := db.decoded[node]
	db.mu.Unlock()
	if ok {
		return found, nil
	}
	records := &section{file: db.file, base: db.records, end: db.end}
	found, err := records.fields(node - db.nodes - separator)
	if err != nil {
		return nil, err
	}
	db.mu.Lock()
	if len(db.decoded) >= maxDecoded {
		db.decoded = map[int64]map[string]string{}
	}
	db.decoded[node] = found
	db.mu.Unlock()
	return found, nil
}

// child is where a node's left (0) or right (1) branch leads.
func (db *mmdb) child(node int64, side int) (int64, error) {
	var b [8]byte
	if _, err := db.file.ReadAt(b[:db.nodeSize], node*db.nodeSize); err != nil {
		return 0, errCorrupt
	}
	switch db.recordBits {
	case 24:
		if side == 0 {
			return int64(b[0])<<16 | int64(b[1])<<8 | int64(b[2]), nil
		}
		return int64(b[3])<<16 | int64(b[4])<<8 | int64(b[5]), nil
	case 28:
		if side == 0 {
			return int64(b[3]>>4)<<24 | int64(b[0])<<16 | int64(b[1])<<8 | int64(b[2]), nil
		}
		return int64(b[3]&0x0f)<<24 | int64(b[4])<<16 | int64(b[5])<<8 | int64(b[6]), nil
	}
	if side == 0 {
		return int64(binary.BigEndian.Uint32(b[:4])), nil
	}
	return int64(binary.BigEndian.Uint32(b[4:])), nil
}

// section is a run of encoded values, whose pointers count from its start.
type section struct {
	file *os.File
	base int64
	end  int64
	// near is the bytes last read, from their place in the section.
	near []byte
	from int64
}

// fields is a map's plain values as text, its nested maps and lists left out.
func (s *section) fields(at int64) (map[string]string, error) {
	kind, size, at, err := s.control(at)
	if err != nil {
		return nil, err
	}
	for hops := 0; kind == typePointer; hops++ {
		if hops == maxDepth {
			return nil, errCorrupt
		}
		if kind, size, at, err = s.control(size); err != nil {
			return nil, err
		}
	}
	if kind != typeMap {
		return nil, errCorrupt
	}
	found := map[string]string{}
	for i := int64(0); i < size; i++ {
		var key, value string
		var plain bool
		if key, plain, at, err = s.value(at, 0); err != nil || !plain {
			return nil, errCorrupt
		}
		if value, plain, at, err = s.value(at, 0); err != nil {
			return nil, err
		}
		if plain {
			found[key] = value
		}
	}
	return found, nil
}

// value reads one value as text, whether it is a plain one, and where the next starts.
func (s *section) value(at int64, depth int) (string, bool, int64, error) {
	if depth == maxDepth {
		return "", false, 0, errCorrupt
	}
	kind, size, next, err := s.control(at)
	if err != nil {
		return "", false, 0, err
	}
	switch kind {
	case typePointer:
		// Read apart, so that the bytes near this value stay at hand.
		target := &section{file: s.file, base: s.base, end: s.end}
		text, plain, _, err := target.value(size, depth+1)
		return text, plain, next, err
	case typeBool:
		return strconv.FormatBool(size != 0), true, next, nil
	case typeMap, typeArray:
		count := size
		if kind == typeMap {
			count *= 2
		}
		for i := int64(0); i < count; i++ {
			if _, _, next, err = s.value(next, depth+1); err != nil {
				return "", false, 0, err
			}
		}
		return "", false, next, nil
	}
	raw, err := s.read(next, size)
	if err != nil {
		return "", false, 0, err
	}
	next += size
	switch kind {
	case typeString:
		return string(raw), true, next, nil
	case typeUint16, typeUint32, typeUint64:
		return strconv.FormatUint(bigEndian(raw), 10), true, next, nil
	case typeInt32:
		return strconv.FormatInt(int64(int32(uint32(bigEndian(raw)))), 10), true, next, nil
	case typeDouble:
		return strconv.FormatFloat(math.Float64frombits(bigEndian(raw)), 'f', -1, 64), true, next, nil
	case typeFloat:
		return strconv.FormatFloat(float64(math.Float32frombits(uint32(bigEndian(raw)))), 'f', -1, 32), true, next, nil
	case typeBytes, typeUint128:
		return "", false, next, nil
	}
	return "", false, 0, errCorrupt
}

// control reads what a value is, its size (a pointer's target, a boolean's value) and where its bytes start.
func (s *section) control(at int64) (int, int64, int64, error) {
	head, err := s.read(at, 1)
	if err != nil {
		return 0, 0, 0, err
	}
	at++
	kind, size := int(head[0]>>5), int64(head[0]&0x1f)
	if kind == typePointer {
		width := (size>>3)&3 + 1
		raw, err := s.read(at, width)
		if err != nil {
			return 0, 0, 0, err
		}
		target := int64(bigEndian(raw))
		if width < 4 {
			target |= (size & 7) << (8 * uint(width))
			target += []int64{0, 2048, 526336}[width-1]
		}
		return kind, target, at + width, nil
	}
	if kind == 0 {
		more, err := s.read(at, 1)
		if err != nil {
			return 0, 0, 0, err
		}
		kind = int(more[0]) + 7
		at++
	}
	if size > 28 {
		width := size - 28
		raw, err := s.read(at, width)
		if err != nil {
			return 0, 0, 0, err
		}
		size = int64(bigEndian(raw)) + []int64{29, 285, 65821}[width-1]
		at += width
	}
	return kind, size, at, nil
}

func (s *section) read(at, size int64) ([]byte, error) {
	if at < 0 || size < 0 || s.base+at+size > s.end {
		return nil, errCorrupt
	}
	if at < s.from || at+size > s.from+int64(len(s.near)) {
		length := size
		if length < window {
			length = window
		}
		if left := s.end - s.base - at; length > left {
			length = left
		}
		near := make([]byte, length)
		if _, err := s.file.ReadAt(near, s.base+at); err != nil {
			return nil, errCorrupt
		}
		s.near = near
		s.from = at
	}
	return s.near[at-s.from : at-s.from+size], nil
}

func bigEndian(raw []byte) uint64 {
	var value uint64
	for _, b := range raw {
		value = value<<8 | uint64(b)
	}
	return value
}
