package obj

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// readerChunk is how much of an object a Reader asks the store for at a time.
const readerChunk = 4 << 20

// ErrNotFound means the store has no such object.
var ErrNotFound = errors.New("no such object")

// Reader reads an object in short ranged requests, each read into memory at
// the speed of the store. It is for handing an object to a slow client.
//
// Piping one long GET through instead makes the store wait for that client,
// and MinIO gives up on a connection whose reader is too slow: at 100 KB/s it
// cut a 134 MB wordlist off after 190 s, with a 200 already sent. A worker at
// the end of an SSH tunnel is that slow, so its lists never arrived.
type Reader struct {
	ctx  context.Context
	st   *Store
	key  string
	size int64
	pos  int64
	buf  []byte // the bytes at [at, at+len(buf))
	at   int64
}

// Open returns a Reader over an object. It fetches the first chunk, so a
// missing object or an unreachable store is an error here and not halfway.
func (s *Store) Open(ctx context.Context, key string) (*Reader, error) {
	r := &Reader{ctx: ctx, st: s, key: key}
	if err := r.fill(); err != nil {
		return nil, err
	}
	return r, nil
}

// Size is the object's length in bytes.
func (r *Reader) Size() int64 { return r.size }

func (r *Reader) Read(p []byte) (int, error) {
	if r.pos >= r.size {
		return 0, io.EOF
	}
	if r.pos < r.at || r.pos >= r.at+int64(len(r.buf)) {
		if err := r.fill(); err != nil {
			return 0, err
		}
	}
	n := copy(p, r.buf[r.pos-r.at:])
	r.pos += int64(n)
	return n, nil
}

func (r *Reader) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		offset += r.pos
	case io.SeekEnd:
		offset += r.size
	}
	if offset < 0 {
		return 0, errors.New("seek before the start of the object")
	}
	r.pos = offset
	return offset, nil
}

// fill loads the chunk at pos, trying a few times: one refused request should
// not end a transfer that has been running for minutes.
func (r *Reader) fill() error {
	var err error
	for try := 0; try < 3; try++ {
		if try > 0 {
			select {
			case <-r.ctx.Done():
				return r.ctx.Err()
			case <-time.After(time.Duration(try) * 500 * time.Millisecond):
			}
		}
		if err = r.fetch(); err == nil || errors.Is(err, ErrNotFound) {
			return err
		}
	}
	return err
}

var readerClient = &http.Client{Timeout: time.Minute}

func (r *Reader) fetch() error {
	url, err := r.st.PresignGet(r.key, 5*time.Minute, time.Now())
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(r.ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", r.pos, r.pos+readerChunk-1))
	resp, err := readerClient.Do(req)
	if err != nil {
		return fmt.Errorf("get %s: %w", r.key, err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusPartialContent:
	case http.StatusNotFound:
		return fmt.Errorf("get %s: %w", r.key, ErrNotFound)
	default:
		return fmt.Errorf("get %s: wanted a range, got %s", r.key, resp.Status)
	}
	// Content-Range: bytes 0-4194303/140842282
	_, total, _ := strings.Cut(resp.Header.Get("Content-Range"), "/")
	size, err := strconv.ParseInt(total, 10, 64)
	if err != nil {
		return fmt.Errorf("get %s: content range %q has no size", r.key, resp.Header.Get("Content-Range"))
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, readerChunk))
	if err != nil {
		return fmt.Errorf("get %s: %w", r.key, err)
	}
	if len(data) == 0 {
		return fmt.Errorf("get %s: empty range at %d", r.key, r.pos)
	}
	r.size, r.buf, r.at = size, data, r.pos
	return nil
}
