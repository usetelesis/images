package vulnscan

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"

	_ "modernc.org/sqlite"
)

// RPM coverage: modern rpmdb (rpm ≥4.16 — RHEL9+, Fedora 33+, CentOS
// Stream) stores package headers as binary blobs in rpmdb.sqlite's
// Packages table. Older Berkeley DB rpm stores are not supported — the
// BDB file format has no stable public spec.

// rpm header tags we need.
const (
	rpmTagName    = 1000
	rpmTagVersion = 1001
	rpmTagRelease = 1002
	rpmTagEpoch   = 1003
	rpmTagArch    = 1022
)

// rpm header entry types.
const (
	rpmTypeNull       = 0
	rpmTypeChar       = 1
	rpmTypeInt8       = 2
	rpmTypeInt16      = 3
	rpmTypeInt32      = 4
	rpmTypeInt64      = 5
	rpmTypeString     = 6
	rpmTypeBin        = 7
	rpmTypeStringArr  = 8
	rpmTypeI18nString = 9
)

// parseRPMDB reads an rpmdb.sqlite payload into packages.
func parseRPMDB(data []byte) ([]Package, error) {
	f, err := tmpFileForDB(data)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // remove the temporary database after use

	db, err := sql.Open("sqlite", f.path+"?mode=ro&_pragma=query_only(1)")
	if err != nil {
		return nil, err
	}
	defer db.Close()

	rows, err := db.QueryContext(context.Background(), "SELECT blob FROM Packages")
	if err != nil {
		return nil, fmt.Errorf("rpmdb query: %w", err)
	}
	defer rows.Close()

	var pkgs []Package
	for rows.Next() {
		var blob []byte
		if err := rows.Scan(&blob); err != nil {
			return nil, err
		}
		p, err := parseRPMHeader(blob)
		if err != nil || p.Name == "" {
			continue
		}
		p.Ecosystem = "rpm"
		pkgs = append(pkgs, p)
	}
	return pkgs, rows.Err()
}

// tmpFileForDB materializes the db to a temp file — sqlite needs seekable I/O.
// The caller removes it via the returned func.
type tmpDB struct {
	path string
}

func tmpFileForDB(data []byte) (tmpDB, error) {
	f, err := os.CreateTemp("", "rpmdb-*.sqlite")
	if err != nil {
		return tmpDB{}, err
	}
	if _, err := f.Write(data); err != nil {
		return tmpDB{}, errors.Join(err, f.Close(), os.Remove(f.Name()))
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		return tmpDB{}, errors.Join(err, os.Remove(name))
	}
	return tmpDB{path: name}, nil
}

// Close removes the temp file.
func (f tmpDB) Close() error { return os.Remove(f.path) }

// parseRPMHeader decodes an rpmdb Packages.blob — the *region* format:
//
//	bytes 0-7   ril (index-entry count incl. trailer) / rdl (data length)
//	bytes 8..   ril × 16-byte index entries (tag, type, offset, count)
//	entry[0]    region trailer (tag 63, BIN) — skipped
//	data store  rdl bytes at 8 + ril*16
func parseRPMHeader(blob []byte) (Package, error) {
	var p Package
	if len(blob) < 24 {
		return p, fmt.Errorf("blob too small")
	}
	ril := binary.BigEndian.Uint32(blob[0:4])
	rdl := binary.BigEndian.Uint32(blob[4:8])
	entryEnd := 8 + int(ril)*16
	if entryEnd > len(blob) {
		return p, fmt.Errorf("truncated index")
	}
	store := blob[entryEnd:]
	if int(rdl) > len(store) {
		return p, fmt.Errorf("truncated store")
	}
	store = store[:rdl]

	readStr := func(off uint32) string {
		if int(off) >= len(store) {
			return ""
		}
		v := store[off:]
		if i := bytes.IndexByte(v, 0); i >= 0 {
			return string(v[:i])
		}
		return ""
	}
	readInt32 := func(off uint32) int64 {
		if int(off)+4 > len(store) {
			return 0
		}
		return int64(binary.BigEndian.Uint32(store[off:]))
	}

	for i := uint32(1); i < ril; i++ { // skip region trailer at [0]
		e := blob[8+i*16:]
		tag := binary.BigEndian.Uint32(e[0:4])
		typ := binary.BigEndian.Uint32(e[4:8])
		off := binary.BigEndian.Uint32(e[8:12])
		cnt := binary.BigEndian.Uint32(e[12:16])

		switch tag {
		case rpmTagName:
			if typ == rpmTypeString || typ == rpmTypeI18nString || typ == rpmTypeStringArr {
				p.Name = readStr(off)
			}
		case rpmTagVersion:
			p.Version = readStr(off)
		case rpmTagRelease:
			if rel := readStr(off); rel != "" {
				p.Version += "-" + rel
			}
		case rpmTagEpoch:
			if typ == rpmTypeInt32 && cnt > 0 {
				if ep := readInt32(off); ep > 0 {
					p.Version = fmt.Sprintf("%d:%s", ep, p.Version)
				}
			}
		case rpmTagArch:
			_ = readStr(off) // parsed for completeness; not surfaced
		}
	}
	return p, nil
}

// parseOSRelease extracts "id:major" from an os-release payload —
// "almalinux:9", "rhel:9", "fedora:40"… — which the matcher expands into
// advisory ecosystem prefixes.
func parseOSRelease(data []byte) string {
	var id, ver, description string
	for _, line := range strings.Split(string(data), "\n") {
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.Trim(strings.TrimSpace(kv[1]), `"'`)
		switch k {
		case "ID":
			id = v
		case "VERSION":
			description = v
		case "VERSION_ID":
			ver = v
		}
	}
	if id == "" {
		return ""
	}
	switch id {
	case "alpine", "ubuntu":
		parts := strings.SplitN(ver, ".", 3)
		if len(parts) > 1 {
			ver = parts[0] + "." + parts[1]
		}
		if id == "ubuntu" && strings.Contains(description, "LTS") {
			ver += ":LTS"
		}
	default:
		ver, _, _ = strings.Cut(ver, ".")
	}
	if ver != "" {
		return id + ":" + ver
	}
	return id
}
