package lookup

import (
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

type DSRecord struct {
	KeyTag     uint16 `json:"keyTag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digestType"`
	Digest     string `json:"digest"`
}

type KeyRecord struct {
	Flags     uint16 `json:"flags"`
	Protocol  uint8  `json:"protocol"`
	Algorithm uint8  `json:"algorithm"`
	PublicKey string `json:"publicKey"`
}

// decodeEach skips malformed entries so that bad key material never fails the
// whole lookup.
func decodeEach[T any](raw json.RawMessage) []T {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil
	}

	var values []T
	for _, item := range items {
		var value T
		if err := json.Unmarshal(item, &value); err == nil {
			values = append(values, value)
		}
	}
	return values
}

// appendDS drops records without a valid hex digest and duplicates, which
// would otherwise collide as metric series.
func appendDS(records []DSRecord, ds DSRecord) []DSRecord {
	ds.Digest = strings.ToUpper(strings.Join(strings.Fields(ds.Digest), ""))
	if _, err := hex.DecodeString(ds.Digest); err != nil || ds.Digest == "" || slices.Contains(records, ds) {
		return records
	}
	return append(records, ds)
}

func appendKey(records []KeyRecord, key KeyRecord) []KeyRecord {
	key.PublicKey = strings.Join(strings.Fields(key.PublicKey), "")
	if key.PublicKey == "" || slices.Contains(records, key) {
		return records
	}
	return append(records, key)
}

// parseDS reads the WHOIS form "keytag algorithm digesttype digest". A
// malformed value yields a record without a digest, which appendDS drops.
func parseDS(val string) DSRecord {
	fields := strings.Fields(val)
	if len(fields) < 4 {
		return DSRecord{}
	}

	keyTag, err := strconv.ParseUint(fields[0], 10, 16)
	if err != nil {
		return DSRecord{}
	}
	algorithm, err := strconv.ParseUint(fields[1], 10, 8)
	if err != nil {
		return DSRecord{}
	}
	digestType, err := strconv.ParseUint(fields[2], 10, 8)
	if err != nil {
		return DSRecord{}
	}

	return DSRecord{
		KeyTag:     uint16(keyTag),
		Algorithm:  uint8(algorithm),
		DigestType: uint8(digestType),
		Digest:     strings.Join(fields[3:], ""),
	}
}
