// Package yolo makes virtual files: files that are on no storage, whose names say
// what they are and how they misbehave. 100gb-latency20s is a file of 100 GB, whose
// requests are answered 20 seconds late.
//
// A name is words, with or without dashes between them, then a label, from the first
// _ (or dot) on, that only tells files apart: 1gb-fail503p30_0001.root. What a name
// asks for beyond the limits of the server (Limits) is refused, never reduced to
// them: a test of 5 TB must not pass because it moved 1 TB.
//
// Uploads are read and thrown away: only their sizes and checksums are remembered
// (Uploads). The directory that they go to says how they misbehave, in the same words.
package yolo

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"
)

// Limits are what the names of virtual files may ask for
type Limits struct {
	MaxSize int64
	// MaxSilence bounds how long a request may go without data: latency, stall, retry
	MaxSilence time.Duration
	// MaxTime bounds how long a request may take in all
	MaxTime time.Duration
}

// File is a virtual file: what its name asks for. Or uploads, of any size: what the
// name of their directory asks for.
type File struct {
	Size int64
	// Latency is how late requests are answered
	Latency time.Duration
	// Rate is how many bytes a second a request is sent (0: as many as it takes)
	Rate int64
	// Stall and Cut are after how many bytes of the file the data stops coming, and
	// the connection is dropped (0: never). A request that starts there, or beyond,
	// is not affected: a client that resumes gets the file, one that starts again
	// does not.
	Stall, Cut int64
	// Corrupt is the offset of a byte sent wrong, or -1
	Corrupt int64
	// Fail is the status that FailPercent of the requests are answered (0: none), with
	// RetryAfter if it is set
	Fail, FailPercent int
	RetryAfter        time.Duration
	// BadSum announces a wrong checksum; a byte of an upload arrives wrong
	BadSum bool
	// Label tells the contents of files apart
	Label string
}

// Words says what names are made of
const Words = `100gb         the size, in b, kb, mb, gb, tb (or kib, mib, gib, tib); every name has one
latency20s    every answer comes 20 seconds late (ms, s, m, h, d)
rate50mb      50 MB of data a second, at most
stall10gb     no more data after 10 GB, until the connection is dropped
cut10gb       the connection is dropped after 10 GB
fail503       every request fails with this status, from 400 to 599
fail503p30    30% of the requests do
retry30s      every request gets 429, with Retry-After: 30; retry30sp10, 10% of them;
              next to fail503p30, its failures have the Retry-After
corrupt10gb   the byte at 10 GB is wrong
badsum        the checksum announced is wrong
_0001         a label, which comes last: files with other labels have other contents
`

// UploadWords says what the names of directories of uploads are made of
const UploadWords = `ok            uploads succeed
latency20s    every answer comes 20 seconds late (ms, s, m, h, d)
rate50mb      50 MB of data a second are taken, at most
stall1gb      no more data is taken after 1 GB, until the connection is dropped
cut1gb        the connection is dropped after 1 GB
fail507       every upload fails with this status, from 400 to 599
fail507p10    10% of the uploads do
retry30s      every upload gets 429, with Retry-After: 30; retry30sp10, 10% of them;
              next to fail507p10, its failures have the Retry-After
badsum        a byte of every upload arrives wrong, and so its checksum is
_cms          a label, which comes last: it only tells directories apart
`

// maxName is the longest name, as of the files of most file systems
const maxName = 255

// Parse reads the name of a virtual file, within limits
func (l Limits) Parse(name string) (*File, error) { return l.parse(name, false) }

// ParseUploads reads the name of a directory of uploads, within limits
func (l Limits) ParseUploads(name string) (*File, error) { return l.parse(name, true) }

func (l Limits) parse(name string, uploads bool) (*File, error) {
	if len(name) > maxName {
		return nil, fmt.Errorf("the name is longer than %d bytes", maxName)
	}
	words, label := cutLabel(name)
	p := parser{limits: l, uploads: uploads, file: File{Corrupt: -1, Label: label}, seen: map[string]string{}}
	if uploads && strings.EqualFold(words, "ok") {
		return &p.file, nil
	}
	for part := range strings.SplitSeq(strings.ToLower(words), "-") {
		if part == "" {
			return nil, fmt.Errorf("%q has no word before, between or after its dashes", name)
		}
		for part != "" {
			rest, err := p.word(part)
			if err != nil {
				return nil, err
			}
			part = rest
		}
	}
	if err := p.check(); err != nil {
		return nil, err
	}
	return &p.file, nil
}

// cutLabel cuts a name where its label starts: at the first _, or dot other than that
// of a number (2.5gb)
func cutLabel(name string) (words, label string) {
	for i := range len(name) {
		switch name[i] {
		case '_':
			return name[:i], name[i:]
		case '.':
			if i == 0 || i+1 == len(name) || !digit(name[i-1]) || !digit(name[i+1]) {
				return name[:i], name[i:]
			}
		}
	}
	return name, ""
}

func digit(c byte) bool { return '0' <= c && c <= '9' }

type parser struct {
	limits  Limits
	uploads bool // the name is that of a directory of uploads
	file    File
	seen    map[string]string // the words read, as written, by kind
	// retryPercent is the percentage of retry, 0 if it has none
	retryPercent int
}

// word reads the word that s starts with, and returns what follows it
func (p *parser) word(s string) (rest string, err error) {
	f := &p.file
	kinds := []string{"latency", "rate", "stall", "cut", "fail", "retry", "badsum", "corrupt", "bigfile"}
	if p.uploads {
		kinds = kinds[:7]
	} else if digit(s[0]) {
		f.Size, rest, err = size(s)
		return rest, p.add("size", s, rest, err)
	}
	for _, kind := range kinds {
		arg, ok := strings.CutPrefix(s, kind)
		if !ok {
			continue
		}
		switch kind {
		case "bigfile":
			rest = arg // it only leads to the size
		case "latency":
			f.Latency, rest, err = duration(arg)
		case "rate":
			if f.Rate, rest, err = size(arg); err == nil && f.Rate == 0 {
				err = errors.New("no data would ever come")
			}
		case "stall":
			f.Stall, rest, err = size(arg)
		case "cut":
			f.Cut, rest, err = size(arg)
		case "corrupt":
			f.Corrupt, rest, err = size(arg)
		case "badsum":
			f.BadSum, rest = true, arg
		case "fail":
			if len(arg) < 3 || !digit(arg[0]) || !digit(arg[1]) || !digit(arg[2]) {
				return "", fmt.Errorf("%q needs a status, as in fail503", s)
			}
			f.Fail, _ = strconv.Atoi(arg[:3])
			if f.Fail < 400 || f.Fail > 599 {
				return "", fmt.Errorf("fail%d is not a failure: they are from 400 to 599", f.Fail)
			}
			f.FailPercent, rest, err = percent(arg[3:])
		case "retry":
			if f.RetryAfter, rest, err = duration(arg); err == nil {
				if p.retryPercent, rest, err = percent(rest); err == nil && f.RetryAfter == 0 {
					err = errors.New("it needs a time after which to retry")
				}
			}
		}
		return rest, p.add(kind, s, rest, err)
	}
	if p.uploads && s == "ok" {
		return "", errors.New("ok comes alone, or with a label: it says that uploads do not misbehave")
	}
	if p.uploads {
		return "", fmt.Errorf("%q is no word of the name of a directory of uploads; they are\n\n%s", s, UploadWords)
	}
	return "", fmt.Errorf("%q is no word of a virtual file's name; they are\n\n%s", s, Words)
}

// add notes the word of a kind that s starts with, up to rest, read with err
func (p *parser) add(kind, s, rest string, err error) error {
	if err != nil {
		return fmt.Errorf("%q: %w", s, err)
	}
	word := strings.TrimSuffix(s, rest)
	if other, ok := p.seen[kind]; ok {
		return fmt.Errorf("%s and %s: a name has one at most", other, word)
	}
	p.seen[kind] = word
	return nil
}

// check refuses the names that make no sense, or ask for more than the limits
func (p *parser) check() error {
	f, l := &p.file, p.limits
	if _, ok := p.seen["size"]; !ok && !p.uploads {
		return errors.New("the name has no size, such as 1gb")
	}
	if f.Size > l.MaxSize {
		return fmt.Errorf("%s is more than the %s that this server allows (yolo.max_size)", p.seen["size"], FormatSize(l.MaxSize))
	}
	for _, w := range []struct {
		kind string
		d    time.Duration
	}{{"latency", f.Latency}, {"retry", f.RetryAfter}} {
		if w.d > l.MaxSilence {
			return fmt.Errorf("%s is more than the %v that this server allows (yolo.max_silence)", p.seen[w.kind], l.MaxSilence)
		}
	}

	for _, w := range []struct {
		kind       string
		at, lowest int64
	}{{"stall", f.Stall, 1}, {"cut", f.Cut, 1}, {"corrupt", f.Corrupt, 0}} {
		word, ok := p.seen[w.kind]
		switch {
		case !ok:
		case p.uploads && w.at < w.lowest:
			return fmt.Errorf("%s: some data comes first", word)
		case p.uploads && w.at >= l.MaxSize: // and no upload would get there
			return fmt.Errorf("%s is not less than the %s that this server allows (yolo.max_size)", word, FormatSize(l.MaxSize))
		case !p.uploads && (w.at < w.lowest || w.at >= f.Size):
			return fmt.Errorf("%s is not inside a file of %s", word, p.seen["size"])
		}
	}
	if f.Stall > 0 && f.Cut > 0 {
		return fmt.Errorf("%s and %s: a file does one or the other", p.seen["stall"], p.seen["cut"])
	}

	switch {
	case f.Fail != 0 && p.retryPercent != 0:
		return fmt.Errorf("%s and %s: the percentage is that of fail", p.seen["fail"], p.seen["retry"])
	case f.Fail == 0 && f.RetryAfter > 0:
		f.Fail, f.FailPercent = 429, p.retryPercent
	}
	if f.Fail != 0 && f.FailPercent == 0 {
		f.FailPercent = 100
	}

	// Each word may be within its limit and the file take years: 100gb-rate1kb
	return l.checkTime(f, f.Size)
}

// checkTime refuses a file of so many bytes that would take too long
func (l Limits) checkTime(f *File, size int64) error {
	seconds := f.Latency.Seconds()
	if f.Stall > 0 {
		seconds += l.MaxSilence.Seconds()
	}
	if f.Rate > 0 {
		seconds += float64(size) / float64(f.Rate)
	}
	if seconds > l.MaxTime.Seconds() {
		return fmt.Errorf("the file would take %s, more than the %v that this server allows (yolo.max_time)", long(seconds), l.MaxTime)
	}
	return nil
}

// CheckUpload refuses an upload of so many bytes, to a directory that asks for f
func (l Limits) CheckUpload(f *File, size int64) error {
	if size > l.MaxSize {
		return ErrSize
	}
	if stop := max(f.Stall, f.Cut); stop > 0 {
		size = min(size, stop)
	}
	return l.checkTime(f, size)
}

// long says how long seconds are
func long(seconds float64) string {
	const day = 24 * 3600
	switch {
	case seconds >= 2*365*day:
		return fmt.Sprintf("%.0f years", seconds/(365*day))
	case seconds >= 2*day:
		return fmt.Sprintf("%.0f days", seconds/day)
	}
	return (time.Duration(math.Ceil(seconds)) * time.Second).String()
}

type unit struct {
	name  string
	value int64
}

// Those that start as another come before it
var (
	sizeUnits = []unit{
		{"kib", 1 << 10}, {"mib", 1 << 20}, {"gib", 1 << 30}, {"tib", 1 << 40}, {"pib", 1 << 50},
		{"kb", 1e3}, {"mb", 1e6}, {"gb", 1e9}, {"tb", 1e12}, {"pb", 1e15}, {"b", 1},
	}
	durationUnits = []unit{
		{"ms", int64(time.Millisecond)}, {"s", int64(time.Second)}, {"m", int64(time.Minute)},
		{"h", int64(time.Hour)}, {"d", 24 * int64(time.Hour)},
	}
)

// size reads the size that s starts with
func size(s string) (n int64, rest string, err error) {
	return quantity(s, sizeUnits, "a size, as in 100gb", "bytes")
}

// duration reads the duration that s starts with
func duration(s string) (time.Duration, string, error) {
	n, rest, err := quantity(s, durationUnits, "a time, as in 20s", "nanoseconds")
	return time.Duration(n), rest, err
}

// quantity reads the number and the unit that s starts with. One that an int64 cannot
// hold is the greatest, which is beyond every limit.
func quantity(s string, units []unit, what, smallest string) (n int64, rest string, err error) {
	i := 0
	for i < len(s) && digit(s[i]) {
		i++
	}
	if i > 0 && i+1 < len(s) && s[i] == '.' && digit(s[i+1]) {
		for i++; i < len(s) && digit(s[i]); i++ {
		}
	}
	number, ok := new(big.Rat).SetString(s[:i])
	if i == 0 || !ok {
		return 0, "", errors.New("it needs " + what)
	}
	for _, u := range units {
		rest, ok := strings.CutPrefix(s[i:], u.name)
		if !ok {
			continue
		}
		number.Mul(number, new(big.Rat).SetInt64(u.value))
		if !number.IsInt() {
			return 0, "", errors.New("it is not a whole number of " + smallest)
		}
		if !number.Num().IsInt64() {
			return math.MaxInt64, rest, nil
		}
		return number.Num().Int64(), rest, nil
	}
	return 0, "", errors.New("it needs a unit, for " + what)
}

// percent reads the percentage that s starts with, as in p30: 0 if there is none
func percent(s string) (n int, rest string, err error) {
	if len(s) < 2 || s[0] != 'p' || !digit(s[1]) {
		return 0, s, nil
	}
	i := 1
	for i < len(s) && digit(s[i]) {
		i++
	}
	if n, err = strconv.Atoi(s[1:i]); err != nil || n < 1 || n > 100 {
		return 0, "", fmt.Errorf("%s is not a percentage from 1 to 100", s[:i])
	}
	return n, s[i:], nil
}

// ParseSize reads a size alone, such as 1TB
func ParseSize(s string) (int64, error) {
	n, rest, err := size(strings.ToLower(s))
	if err == nil && rest != "" {
		err = fmt.Errorf("%q after it", rest)
	}
	if err != nil {
		return 0, fmt.Errorf("%q is not a size, such as 1TB: %w", s, err)
	}
	return n, nil
}

// FormatSize writes a size as ParseSize reads it
func FormatSize(n int64) string {
	best := unit{"b", 1}
	for _, u := range sizeUnits {
		if n != 0 && n%u.value == 0 && u.value > best.value {
			best = u
		}
	}
	name := strings.ToUpper(best.name)
	if len(name) == 3 {
		name = name[:1] + "iB"
	}
	return fmt.Sprint(n/best.value) + name
}
