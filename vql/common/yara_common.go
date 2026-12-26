package common

import (
	"github.com/Velocidex/ordereddict"
	"www.velocidex.com/golang/velociraptor/accessors"
	"www.velocidex.com/golang/velociraptor/uploads"
)

type YaraHit struct {
	Name    string
	Offset  uint64
	HexData []string
	Data    []byte
}

type YaraResult struct {
	Rule     string
	Meta     *ordereddict.Dict
	Tags     []string
	String   *YaraHit
	File     accessors.FileInfo
	FileName *accessors.OSPath
}

// Scans the data from the start to the end offset. Returns the offset
// it got to, and true when we do not need any more hits.
type rangeScanner func(start, end uint64) (pos uint64, done bool)

// Scans all the ranges of the reader which have data.
func scanRanges(
	reader uploads.RangeReader, start, end uint64, scan rangeScanner) {

	ranges := reader.Ranges()

	fragmented, ok := reader.(uploads.FragmentedReader)
	if !ok {
		scanEachRange(ranges, start, end, scan)
		return
	}

	// The strings of a rule can be in different fragments of a file, so
	// scan the fragments together.
	scanEachRange(fragmented.JoinedRanges(), start, end,
		func(start, end uint64) (uint64, bool) {
			pos, done := scan(start, end)
			if done || pos >= end {
				return pos, done
			}

			// One of the fragments can not be read. Scan the rest of
			// them separately so we only miss this one.
			return end, scanEachRange(ranges, pos, end, scan)
		})
}

func scanEachRange(
	ranges []uploads.Range, start, end uint64, scan rangeScanner) bool {
	for _, rng := range ranges {
		if rng.IsSparse {
			continue
		}

		scan_start := max(uint64(rng.Offset), start)
		scan_end := uint64(rng.Offset + rng.Length)
		if end > 0 {
			scan_end = min(scan_end, end)
		}

		if scan_start >= scan_end {
			continue
		}

		_, done := scan(scan_start, scan_end)
		if done {
			return true
		}
	}
	return false
}
