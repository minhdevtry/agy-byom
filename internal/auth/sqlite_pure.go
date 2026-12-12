package auth

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
)

// Minimal pure-Go read-only SQLite3 + WAL reader for Firefox cookies.sqlite.
// Avoids CGO, external modules, and external python/sqlite3 runtime dependencies.

type sqlitePager struct {
	pageSize int
	rawDB    []byte
	walPages map[uint32][]byte // 1-based page number -> latest committed WAL page frame
}

func openSQLitePager(dbPath, walPath string) (*sqlitePager, error) {
	raw, err := os.ReadFile(dbPath)
	if err != nil {
		return nil, err
	}
	if len(raw) < 100 || string(raw[:16]) != "SQLite format 3\x00" {
		return nil, errors.New("not a valid SQLite3 database header")
	}
	ps := int(binary.BigEndian.Uint16(raw[16:18]))
	if ps == 1 {
		ps = 65536
	}
	if ps < 512 || (ps&(ps-1)) != 0 {
		return nil, fmt.Errorf("invalid SQLite page size: %d", ps)
	}
	p := &sqlitePager{
		pageSize: ps,
		rawDB:    raw,
		walPages: make(map[uint32][]byte),
	}
	if walPath != "" {
		if walBytes, err := os.ReadFile(walPath); err == nil && len(walBytes) >= 32 {
			p.applyWAL(walBytes)
		}
	}
	return p, nil
}

func (p *sqlitePager) applyWAL(wal []byte) {
	magic := binary.BigEndian.Uint32(wal[0:4])
	if magic != 0x377f0682 && magic != 0x377f0683 {
		return
	}
	walPS := int(binary.BigEndian.Uint32(wal[8:12]))
	if walPS != p.pageSize {
		return
	}
	salt1 := binary.BigEndian.Uint32(wal[16:20])
	salt2 := binary.BigEndian.Uint32(wal[20:24])
	frameSize := 24 + p.pageSize
	// Collect frames belonging to the active salt generation and keep committed txns.
	pending := make(map[uint32][]byte)
	for off := 32; off+frameSize <= len(wal); off += frameSize {
		hdr := wal[off : off+24]
		pgNo := binary.BigEndian.Uint32(hdr[0:4])
		commitPages := binary.BigEndian.Uint32(hdr[4:8])
		fSalt1 := binary.BigEndian.Uint32(hdr[8:12])
		fSalt2 := binary.BigEndian.Uint32(hdr[12:16])
		if fSalt1 != salt1 || fSalt2 != salt2 || pgNo == 0 {
			break
		}
		pageData := wal[off+24 : off+frameSize]
		pending[pgNo] = pageData
		if commitPages != 0 {
			for k, v := range pending {
				p.walPages[k] = v
			}
			clear(pending)
		}
	}
}

func (p *sqlitePager) page(pgNo uint32) ([]byte, error) {
	if pgNo == 0 {
		return nil, errors.New("invalid page 0")
	}
	if wp, ok := p.walPages[pgNo]; ok && len(wp) == p.pageSize {
		return wp, nil
	}
	off := int(pgNo-1) * p.pageSize
	if off < 0 || off+p.pageSize > len(p.rawDB) {
		return nil, fmt.Errorf("sqlite page %d out of bounds", pgNo)
	}
	return p.rawDB[off : off+p.pageSize], nil
}

func (p *sqlitePager) readTableRows(rootPage uint32) ([][]any, error) {
	var rows [][]any
	if err := p.walkTableBTree(rootPage, &rows, 0); err != nil {
		return nil, err
	}
	return rows, nil
}

func (p *sqlitePager) walkTableBTree(pgNo uint32, rows *[][]any, depth int) error {
	if depth > 64 {
		return errors.New("sqlite B-tree depth exceeded")
	}
	pg, err := p.page(pgNo)
	if err != nil {
		return err
	}
	hdrOff := 0
	if pgNo == 1 {
		hdrOff = 100
	}
	if hdrOff+8 > len(pg) {
		return errors.New("corrupt sqlite B-tree page header")
	}
	pageType := pg[hdrOff]
	cellCount := int(binary.BigEndian.Uint16(pg[hdrOff+3 : hdrOff+5]))
	ptrStart := hdrOff + 8
	if pageType == 0x05 { // interior table b-tree has 4-byte right-most child pointer
		ptrStart = hdrOff + 12
	}
	if ptrStart+cellCount*2 > len(pg) {
		return errors.New("corrupt sqlite cell pointer array")
	}

	switch pageType {
	case 0x05: // interior table b-tree
		for i := 0; i < cellCount; i++ {
			cOff := int(binary.BigEndian.Uint16(pg[ptrStart+i*2 : ptrStart+i*2+2]))
			if cOff+4 > len(pg) {
				return errors.New("corrupt interior cell")
			}
			child := binary.BigEndian.Uint32(pg[cOff : cOff+4])
			if err := p.walkTableBTree(child, rows, depth+1); err != nil {
				return err
			}
		}
		rightChild := binary.BigEndian.Uint32(pg[hdrOff+8 : hdrOff+12])
		return p.walkTableBTree(rightChild, rows, depth+1)

	case 0x0D: // leaf table b-tree
		usable := p.pageSize
		maxLocal := usable - 35
		minLocal := ((usable - 12) * 32 / 255) - 23
		for i := 0; i < cellCount; i++ {
			cOff := int(binary.BigEndian.Uint16(pg[ptrStart+i*2 : ptrStart+i*2+2]))
			payloadLen, n1 := readSQLiteVarint(pg, cOff)
			_, n2 := readSQLiteVarint(pg, cOff+n1) // rowid
			dataStart := cOff + n1 + n2
			if payloadLen <= 0 || dataStart >= len(pg) {
				continue
			}
			payload, err := p.assemblePayload(pg, dataStart, int(payloadLen), maxLocal, minLocal, usable)
			if err != nil {
				continue
			}
			vals, err := decodeSQLiteRecord(payload)
			if err == nil {
				*rows = append(*rows, vals)
			}
		}
		return nil
	default:
		return fmt.Errorf("unexpected sqlite table page type 0x%02x", pageType)
	}
}

func (p *sqlitePager) assemblePayload(pg []byte, start, totalLen, maxLocal, minLocal, usable int) ([]byte, error) {
	if totalLen <= maxLocal {
		if start+totalLen > len(pg) {
			return nil, errors.New("payload truncated")
		}
		return pg[start : start+totalLen], nil
	}
	k := minLocal + ((totalLen - minLocal) % (usable - 4))
	localLen := minLocal
	if k <= maxLocal {
		localLen = k
	}
	if start+localLen+4 > len(pg) {
		return nil, errors.New("overflow header truncated")
	}
	out := make([]byte, 0, totalLen)
	out = append(out, pg[start:start+localLen]...)
	ovPg := binary.BigEndian.Uint32(pg[start+localLen : start+localLen+4])
	hops := 0
	for len(out) < totalLen && ovPg != 0 {
		hops++
		if hops > 256 {
			return nil, errors.New("overflow chain too long")
		}
		op, err := p.page(ovPg)
		if err != nil {
			return nil, err
		}
		nextPg := binary.BigEndian.Uint32(op[0:4])
		take := min(totalLen-len(out), p.pageSize-4)
		out = append(out, op[4:4+take]...)
		ovPg = nextPg
	}
	return out, nil
}

func decodeSQLiteRecord(payload []byte) ([]any, error) {
	hdrSize, pos := readSQLiteVarint(payload, 0)
	if hdrSize <= 0 || int(hdrSize) > len(payload) {
		return nil, errors.New("invalid record header size")
	}
	var serialTypes []uint64
	for pos < int(hdrSize) {
		st, n := readSQLiteVarint(payload, pos)
		if n == 0 {
			break
		}
		serialTypes = append(serialTypes, st)
		pos += n
	}
	dataOff := int(hdrSize)
	vals := make([]any, len(serialTypes))
	for i, st := range serialTypes {
		switch st {
		case 0:
			vals[i] = nil
		case 1:
			if dataOff+1 <= len(payload) {
				vals[i] = int64(int8(payload[dataOff]))
				dataOff++
			}
		case 2:
			if dataOff+2 <= len(payload) {
				vals[i] = int64(int16(binary.BigEndian.Uint16(payload[dataOff : dataOff+2])))
				dataOff += 2
			}
		case 3:
			if dataOff+3 <= len(payload) {
				v := int32(payload[dataOff])<<16 | int32(payload[dataOff+1])<<8 | int32(payload[dataOff+2])
				if v&0x800000 != 0 {
					v |= -0x1000000
				}
				vals[i] = int64(v)
				dataOff += 3
			}
		case 4:
			if dataOff+4 <= len(payload) {
				vals[i] = int64(int32(binary.BigEndian.Uint32(payload[dataOff : dataOff+4])))
				dataOff += 4
			}
		case 5:
			if dataOff+6 <= len(payload) {
				var v int64
				for j := 0; j < 6; j++ {
					v = (v << 8) | int64(payload[dataOff+j])
				}
				if v&(1<<47) != 0 {
					v |= ^((int64(1) << 48) - 1)
				}
				vals[i] = v
				dataOff += 6
			}
		case 6:
			if dataOff+8 <= len(payload) {
				vals[i] = int64(binary.BigEndian.Uint64(payload[dataOff : dataOff+8]))
				dataOff += 8
			}
		case 7:
			if dataOff+8 <= len(payload) {
				vals[i] = math.Float64frombits(binary.BigEndian.Uint64(payload[dataOff : dataOff+8]))
				dataOff += 8
			}
		case 8:
			vals[i] = int64(0)
		case 9:
			vals[i] = int64(1)
		default:
			if st >= 12 {
				sz := int((st - 12) / 2)
				if st&1 == 0 {
					sz = int((st - 12) / 2)
				} else {
					sz = int((st - 13) / 2)
				}
				if dataOff+sz > len(payload) {
					return nil, errors.New("record data out of bounds")
				}
				chunk := payload[dataOff : dataOff+sz]
				dataOff += sz
				if st&1 == 1 {
					vals[i] = string(chunk)
				} else {
					b := make([]byte, len(chunk))
					copy(b, chunk)
					vals[i] = b
				}
			}
		}
	}
	return vals, nil
}

func readSQLiteVarint(buf []byte, start int) (uint64, int) {
	var val uint64
	for i := 0; i < 8; i++ {
		if start+i >= len(buf) {
			return 0, 0
		}
		b := buf[start+i]
		val = (val << 7) | uint64(b&0x7f)
		if b&0x80 == 0 {
			return val, i + 1
		}
	}
	if start+8 >= len(buf) {
		return 0, 0
	}
	val = (val << 8) | uint64(buf[start+8])
	return val, 9
}

// readFirefoxGoogleCookiesPureGo parses Firefox's cookies.sqlite (+ optional -wal)
// in pure Go without external libraries or subprocesses.
func readFirefoxGoogleCookiesPureGo(dbPath, walPath string) ([]GeminiWebCookie, error) {
	pager, err := openSQLitePager(dbPath, walPath)
	if err != nil {
		return nil, err
	}
	schemaRows, err := pager.readTableRows(1)
	if err != nil {
		return nil, err
	}
	var rootPage uint32
	var ddl string
	for _, r := range schemaRows {
		if len(r) < 5 {
			continue
		}
		typ, _ := r[0].(string)
		name, _ := r[1].(string)
		if typ == "table" && name == "moz_cookies" {
			if rp, ok := asInt64(r[3]); ok && rp > 0 {
				rootPage = uint32(rp)
			}
			ddl, _ = r[4].(string)
			break
		}
	}
	if rootPage == 0 {
		return nil, errors.New("moz_cookies table not found in Firefox cookies.sqlite")
	}
	cols := parseSQLiteColumnOrder(ddl)
	idxName := colIndex(cols, "name")
	idxVal := colIndex(cols, "value")
	idxHost := colIndex(cols, "host")
	idxPath := colIndex(cols, "path")
	idxSec := colIndex(cols, "isSecure")
	idxHttp := colIndex(cols, "isHttpOnly")
	idxExp := colIndex(cols, "expiry")
	if idxName < 0 || idxVal < 0 || idxHost < 0 {
		return nil, errors.New("unexpected moz_cookies schema columns")
	}

	rows, err := pager.readTableRows(rootPage)
	if err != nil {
		return nil, err
	}
	out := make([]GeminiWebCookie, 0, 32)
	for _, r := range rows {
		host, _ := rowStr(r, idxHost)
		if !strings.HasSuffix(strings.ToLower(strings.TrimSpace(host)), "google.com") {
			continue
		}
		name, _ := rowStr(r, idxName)
		val, _ := rowStr(r, idxVal)
		if name == "" || val == "" {
			continue
		}
		p, _ := rowStr(r, idxPath)
		if p == "" {
			p = "/"
		}
		var exp float64
		if idxExp >= 0 {
			if iv, ok := asInt64(rowAt(r, idxExp)); ok {
				exp = float64(iv)
			} else if fv, ok := rowAt(r, idxExp).(float64); ok {
				exp = fv
			}
		}
		out = append(out, GeminiWebCookie{
			Name:     name,
			Value:    val,
			Domain:   host,
			Path:     p,
			Secure:   idxSec >= 0 && rowBool(r, idxSec),
			HTTPOnly: idxHttp >= 0 && rowBool(r, idxHttp),
			Expires:  exp,
		})
	}
	if len(out) == 0 {
		return nil, errors.New("no google.com cookies found in Firefox moz_cookies")
	}
	return out, nil
}

func parseSQLiteColumnOrder(ddl string) []string {
	start := strings.IndexByte(ddl, '(')
	end := strings.LastIndexByte(ddl, ')')
	if start < 0 || end <= start {
		return nil
	}
	body := ddl[start+1 : end]
	parts := bytes.Split([]byte(body), []byte{','})
	var cols []string
	for _, p := range parts {
		fields := strings.Fields(strings.TrimSpace(string(p)))
		if len(fields) == 0 {
			continue
		}
		first := strings.Trim(fields[0], "`\"[]")
		upper := strings.ToUpper(first)
		if upper == "CONSTRAINT" || upper == "PRIMARY" || upper == "UNIQUE" || upper == "CHECK" || upper == "FOREIGN" {
			continue
		}
		cols = append(cols, first)
	}
	return cols
}

func colIndex(cols []string, target string) int {
	for i, c := range cols {
		if strings.EqualFold(c, target) {
			return i
		}
	}
	return -1
}

func rowAt(r []any, idx int) any {
	if idx < 0 || idx >= len(r) {
		return nil
	}
	return r[idx]
}

func rowStr(r []any, idx int) (string, bool) {
	v := rowAt(r, idx)
	s, ok := v.(string)
	return s, ok
}

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case float64:
		return int64(x), true
	default:
		return 0, false
	}
}

func rowBool(r []any, idx int) bool {
	if v, ok := asInt64(rowAt(r, idx)); ok {
		return v != 0
	}
	return false
}
