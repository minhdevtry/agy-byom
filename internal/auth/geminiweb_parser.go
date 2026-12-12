package auth

import (
	"encoding/json"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ExtractGeminiRPCFrames strips Google's anti-XSSI prefix and decodes
// length-prefixed UTF-16 JSON envelopes returned by batchexecute / StreamGenerate.
func ExtractGeminiRPCFrames(text string) []any {
	parser := &GeminiFrameParser{}
	frames := parser.Feed(text)
	frames = append(frames, parser.Flush()...)
	if len(frames) > 0 {
		return frames
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(text, ")]}'"))
	if trimmed == "" {
		return nil
	}
	var raw any
	if json.Unmarshal([]byte(trimmed), &raw) != nil {
		return nil
	}
	if arr, ok := raw.([]any); ok {
		return arr
	}
	return []any{raw}
}

// GeminiFrameParser incrementally decodes Google's UTF-16 length-prefixed
// response stream into complete JSON envelopes.
type GeminiFrameParser struct {
	buf           string
	prefixChecked bool
	haveLen       bool
	expectedUnits int
	payloadStart  int
	scannedBytes  int
	scannedUnits  int
}

// Feed appends stream text and returns any newly completed envelopes.
func (p *GeminiFrameParser) Feed(chunk string) []any {
	if chunk != "" {
		p.buf += chunk
	}
	p.stripPrefixOnce()

	var out []any
	for {
		if !p.haveLen && !p.readLengthMarker() {
			break
		}
		p.scanPayload()
		if p.scannedUnits < p.expectedUnits {
			break
		}
		end := p.payloadStart + p.scannedBytes
		rawFrame := strings.TrimSpace(p.buf[p.payloadStart:end])
		p.buf = p.buf[end:]
		p.resetFrame()
		if rawFrame == "" {
			continue
		}
		var parsed any
		if json.Unmarshal([]byte(rawFrame), &parsed) != nil {
			continue
		}
		if arr, ok := parsed.([]any); ok {
			out = append(out, arr...)
		} else {
			out = append(out, parsed)
		}
	}
	return out
}

// Flush drains any complete trailing frame after EOF.
func (p *GeminiFrameParser) Flush() []any {
	return p.Feed("")
}

func (p *GeminiFrameParser) resetFrame() {
	p.haveLen = false
	p.expectedUnits = 0
	p.payloadStart = 0
	p.scannedBytes = 0
	p.scannedUnits = 0
}

func (p *GeminiFrameParser) stripPrefixOnce() {
	if p.prefixChecked {
		return
	}
	const prefix = ")]}'"
	if len(p.buf) < len(prefix) && strings.HasPrefix(prefix, p.buf) {
		return
	}
	if strings.HasPrefix(p.buf, prefix) {
		p.buf = strings.TrimLeftFunc(p.buf[len(prefix):], unicode.IsSpace)
	}
	p.prefixChecked = true
}

func (p *GeminiFrameParser) readLengthMarker() bool {
	p.buf = strings.TrimLeftFunc(p.buf, unicode.IsSpace)
	if p.buf == "" {
		return false
	}
	nl := strings.IndexByte(p.buf, '\n')
	if nl <= 0 {
		return false
	}
	digits := strings.TrimSpace(p.buf[:nl])
	if digits == "" {
		return false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(digits)
	if err != nil || n <= 0 {
		return false
	}
	p.haveLen = true
	p.expectedUnits = n
	p.payloadStart = len(digits) // match Gemini StreamingFrameParser starting immediately after digits (includes '\n')
	p.scannedBytes = 0
	p.scannedUnits = 0
	return true
}

func (p *GeminiFrameParser) scanPayload() {
	idx := p.payloadStart + p.scannedBytes
	for p.scannedUnits < p.expectedUnits && idx < len(p.buf) {
		if !utf8.FullRuneInString(p.buf[idx:]) {
			break
		}
		r, size := utf8.DecodeRuneInString(p.buf[idx:])
		if size <= 0 {
			break
		}
		units := 1
		if r > 0xFFFF {
			units = 2
		}
		if p.scannedUnits+units > p.expectedUnits {
			break
		}
		p.scannedUnits += units
		p.scannedBytes += size
		idx += size
	}
}

// JSPBNested traverses slice indices (int) or object keys (string) safely.
func JSPBNested(data any, path ...any) any {
	cur := data
	for _, key := range path {
		switch k := key.(type) {
		case int:
			arr, ok := cur.([]any)
			if !ok {
				return nil
			}
			idx := k
			if idx < 0 {
				idx += len(arr)
			}
			if idx < 0 || idx >= len(arr) {
				return nil
			}
			cur = arr[idx]
		case string:
			m, ok := cur.(map[string]any)
			if !ok {
				return nil
			}
			v, exists := m[k]
			if !exists {
				return nil
			}
			cur = v
		default:
			return nil
		}
	}
	return cur
}

// JSPBField reads positional index or trailing sparse JSPB bundle key str(idx+1).
func JSPBField(container any, index int) any {
	arr, ok := container.([]any)
	if !ok || len(arr) == 0 {
		return nil
	}
	var val any
	if index >= 0 && index < len(arr) {
		val = arr[index]
	}
	isEmpty := val == nil
	if _, isMap := val.(map[string]any); isMap {
		isEmpty = true
	} else if s, ok := val.([]any); ok && len(s) == 0 {
		isEmpty = true
	}
	if isEmpty {
		if bundle, ok := arr[len(arr)-1].(map[string]any); ok {
			val = bundle[strconv.Itoa(index+1)]
		}
	}
	return val
}

// JSPBString extracts a string safely from nested path.
func JSPBString(data any, path ...any) string {
	s, _ := JSPBNested(data, path...).(string)
	return s
}

// JSPBInt extracts an int safely from JSON number at nested path.
func JSPBInt(data any, path ...any) (int, bool) {
	v := JSPBNested(data, path...)
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	default:
		return 0, false
	}
}
