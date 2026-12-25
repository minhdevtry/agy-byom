package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"agy-byom/internal/protocol"
)

const workbuddySSEFrameLimit = 1 << 20

// normalizeWorkBuddySSE reads a WorkBuddy SSE body to completion and returns
// the repaired stream. Unary collection uses this; streaming clients should
// use normalizeWorkBuddySSEStream so frames are forwarded as they arrive.
func normalizeWorkBuddySSE(src io.Reader) ([]byte, error) {
	var out bytes.Buffer
	if err := writeNormalizedWorkBuddySSE(&out, src); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// normalizeWorkBuddySSEStream repairs WorkBuddy SSE frames incrementally.
// The returned reader yields each normalized frame as soon as the upstream
// frame is complete; callers must Close it to unblock the transformer.
func normalizeWorkBuddySSEStream(src io.Reader) io.ReadCloser {
	pr, pw := io.Pipe()
	go func() {
		err := writeNormalizedWorkBuddySSE(pw, src)
		_ = pw.CloseWithError(err)
	}()
	return pr
}

func writeNormalizedWorkBuddySSE(dst io.Writer, src io.Reader) error {
	ids := map[string]bool{}
	indexes := map[string]int{}
	nextIndex := 0

	flushFrame := func(text string) error {
		if len(text) > workbuddySSEFrameLimit {
			return fmt.Errorf("WorkBuddy SSE frame is too large")
		}
		lines := strings.Split(text, "\n")
		var dataLines []string
		for _, line := range lines {
			line = strings.TrimRight(line, "\r")
			if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
		}
		payload := strings.Join(dataLines, "\n")
		if payload == "" || strings.TrimSpace(payload) == "[DONE]" {
			if _, err := io.WriteString(dst, text); err != nil {
				return err
			}
			if !strings.HasSuffix(text, "\n") {
				if _, err := io.WriteString(dst, "\n"); err != nil {
					return err
				}
			}
			_, err := io.WriteString(dst, "\n")
			return err
		}
		var value map[string]any
		if err := json.Unmarshal([]byte(payload), &value); err != nil {
			return fmt.Errorf("WorkBuddy returned malformed SSE JSON")
		}
		if _, hasErr := value["error"]; hasErr {
			return fmt.Errorf("WorkBuddy reported a stream error")
		}
		if code, ok := value["code"].(float64); ok && int(code) != 0 {
			return fmt.Errorf("WorkBuddy reported a stream error")
		}
		if choices, ok := value["choices"].([]any); ok {
			for _, rawChoice := range choices {
				choice, _ := rawChoice.(map[string]any)
				delta, _ := choice["delta"].(map[string]any)
				calls, _ := delta["tool_calls"].([]any)
				for _, rawCall := range calls {
					call, _ := rawCall.(map[string]any)
					if call == nil {
						continue
					}
					id, _ := call["id"].(string)
					idx, hasIndex := jsonInt(call["index"])
					if !hasIndex {
						if id != "" {
							if known, ok := indexes[id]; ok {
								idx = known
							} else {
								idx = nextIndex
								nextIndex++
								indexes[id] = idx
							}
						} else if nextIndex > 0 {
							idx = nextIndex - 1
						} else {
							idx = nextIndex
							nextIndex++
						}
						call["index"] = idx
					} else {
						if idx+1 > nextIndex {
							nextIndex = idx + 1
						}
						if id != "" {
							indexes[id] = idx
						}
					}
					if id != "" {
						if ids[id] {
							delete(call, "id")
						} else {
							ids[id] = true
						}
					}
				}
			}
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return fmt.Errorf("WorkBuddy returned malformed SSE JSON")
		}
		if _, err := io.WriteString(dst, "data: "); err != nil {
			return err
		}
		if _, err := dst.Write(encoded); err != nil {
			return err
		}
		_, err = io.WriteString(dst, "\n\n")
		return err
	}

	reader := bufio.NewReader(src)
	var pending bytes.Buffer
	tmp := make([]byte, 32*1024)
	for {
		n, err := reader.Read(tmp)
		if n > 0 {
			pending.Write(tmp[:n])
			for {
				frame, rest, found := splitWorkBuddySSEFrame(pending.Bytes())
				if !found {
					if pending.Len() > workbuddySSEFrameLimit {
						return fmt.Errorf("WorkBuddy SSE frame is too large")
					}
					break
				}
				if ferr := flushFrame(frame); ferr != nil {
					return ferr
				}
				pending.Reset()
				pending.Write(rest)
			}
		}
		if err != nil {
			if err == io.EOF {
				if strings.TrimSpace(pending.String()) != "" {
					return flushFrame(pending.String())
				}
				return nil
			}
			return fmt.Errorf("WorkBuddy stream could not be read")
		}
	}
}

func splitWorkBuddySSEFrame(pending []byte) (frame string, rest []byte, found bool) {
	text := string(pending)
	idx := strings.Index(text, "\n\n")
	alt := strings.Index(text, "\r\n\r\n")
	sepLen := 2
	if alt >= 0 && (idx < 0 || alt < idx) {
		idx = alt
		sepLen = 4
	}
	if idx < 0 {
		return "", pending, false
	}
	return text[:idx], pending[idx+sepLen:], true
}

func jsonInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		if n == float64(int(n)) {
			return int(n), true
		}
	case json.Number:
		i, err := n.Int64()
		if err == nil {
			return int(i), true
		}
	case int:
		return n, true
	}
	return 0, false
}

func collectWorkBuddyOpenAIStream(src io.Reader) (*protocol.OpenAIResponse, error) {
	scanner := bufio.NewScanner(src)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	resp := &protocol.OpenAIResponse{Choices: []protocol.OpenAIChoice{{Index: 0, Message: &protocol.OpenAIRespMsg{Role: "assistant"}}}}
	msg := resp.Choices[0].Message
	type accTool struct {
		id, name, args string
	}
	tools := map[int]*accTool{}
	saw := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" {
			continue
		}
		if payload == "[DONE]" {
			break
		}
		var ev protocol.OpenAIResponse
		if err := json.Unmarshal([]byte(payload), &ev); err != nil {
			return nil, fmt.Errorf("WorkBuddy returned malformed SSE JSON")
		}
		saw = true
		if ev.Error != nil {
			return nil, fmt.Errorf("WorkBuddy reported a stream error")
		}
		if ev.ID != "" {
			resp.ID = ev.ID
		}
		if ev.Model != "" {
			resp.Model = ev.Model
		}
		if ev.Usage != nil {
			resp.Usage = ev.Usage
		}
		if len(ev.Choices) == 0 {
			continue
		}
		ch := ev.Choices[0]
		if ch.FinishReason != "" {
			resp.Choices[0].FinishReason = ch.FinishReason
		}
		delta := ch.Delta
		if delta == nil {
			delta = ch.Message
		}
		if delta == nil {
			continue
		}
		if delta.Content != "" {
			msg.Content += delta.Content
		}
		if delta.ReasoningContent != "" {
			msg.ReasoningContent += delta.ReasoningContent
		} else if delta.Reasoning != "" {
			msg.ReasoningContent += delta.Reasoning
		}
		for i, tc := range delta.ToolCalls {
			idx := i
			if tc.Index != nil {
				idx = *tc.Index
			}
			at, ok := tools[idx]
			if !ok {
				at = &accTool{}
				tools[idx] = at
			}
			if tc.ID != "" {
				at.id = tc.ID
			}
			if tc.Function.Name != "" {
				at.name = tc.Function.Name
			}
			if tc.Function.Arguments != "" {
				at.args += tc.Function.Arguments
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if !saw {
		return nil, fmt.Errorf("WorkBuddy stream ended without any valid chunks")
	}
	if len(tools) > 0 {
		max := -1
		for idx := range tools {
			if idx > max {
				max = idx
			}
		}
		for i := 0; i <= max; i++ {
			at := tools[i]
			if at == nil {
				continue
			}
			msg.ToolCalls = append(msg.ToolCalls, protocol.OpenAIToolCall{
				ID: at.id, Type: "function", Function: protocol.OpenAIFunctionCall{Name: at.name, Arguments: at.args},
			})
		}
	}
	return resp, nil
}
