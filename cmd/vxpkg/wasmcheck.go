package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

const (
	wasmSecCustom    byte = 0
	wasmSecImport    byte = 2
	wasmSecTable     byte = 4
	wasmSecMemory    byte = 5
	wasmSecExport    byte = 7
	wasmSecDataCount byte = 12

	wasmHeaderLen          = 8
	vraxterHostModuleName  = "vraxter_host"
	wasiSnapshotPreview1   = "wasi_snapshot_preview1"
	fuelGlobalExportName   = "__vraxter_fuel"
	fuelExhaustedExport    = "__vraxter_fuel_exhausted"
	maxWASMTableCount      = uint32(16)
	maxWASMTableElements   = uint32(10000)
)

// WASMReport summarizes static binary analysis matching vraxter-core CheckWASM.
type WASMReport struct {
	SizeBytes          int      `json:"size_bytes"`
	InitialMemoryPages uint32   `json:"initial_memory_pages"`
	TableCount         uint32   `json:"table_count"`
	MaxTableElements   uint32   `json:"max_table_elements"`
	Imports            []string `json:"imports"`
	Exports            []string `json:"exports"`
}

type wasmSection struct {
	id      byte
	payload []byte
}

// CheckWASM performs static validation mirroring vraxter-core/internal/sandbox/wasmcheck.go
// plus confirms the module exports _start or run for wasip1 compatibility.
func CheckWASM(wasmBytes []byte, manifest SkillManifest) (WASMReport, error) {
	sections, err := parseWASMSections(wasmBytes)
	if err != nil {
		return WASMReport{}, err
	}
	extraAllowed := make(map[string]struct{}, len(manifest.AllowedImports))
	for _, imp := range manifest.AllowedImports {
		extraAllowed[strings.TrimSpace(imp)] = struct{}{}
	}

	report := WASMReport{SizeBytes: len(wasmBytes)}
	hasEntry := false

	for _, sec := range sections {
		switch sec.id {
		case wasmSecImport:
			imports, err := checkImportSection(sec.payload, manifest.Network, extraAllowed)
			if err != nil {
				return WASMReport{}, err
			}
			report.Imports = imports
		case wasmSecTable:
			tblCount, maxElems, err := checkTableSection(sec.payload)
			if err != nil {
				return WASMReport{}, err
			}
			report.TableCount = tblCount
			report.MaxTableElements = maxElems
		case wasmSecMemory:
			initPages, err := checkMemorySection(sec.payload, manifest.Limits.MaxMemoryPages)
			if err != nil {
				return WASMReport{}, err
			}
			report.InitialMemoryPages = initPages
		case wasmSecExport:
			exports, foundEntry, err := checkExportSection(sec.payload)
			if err != nil {
				return WASMReport{}, err
			}
			report.Exports = exports
			if foundEntry {
				hasEntry = true
			}
		}
	}
	if !hasEntry {
		return WASMReport{}, errors.New("WASM module must export _start or run entrypoint")
	}
	return report, nil
}

func parseWASMSections(wasmBytes []byte) ([]wasmSection, error) {
	if len(wasmBytes) < wasmHeaderLen || !bytes.Equal(wasmBytes[:wasmHeaderLen], []byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00}) {
		return nil, errors.New("invalid WASM binary header or version")
	}
	pos := wasmHeaderLen
	var sections []wasmSection
	for pos < len(wasmBytes) {
		secID := wasmBytes[pos]
		pos++
		if secID > wasmSecDataCount {
			return nil, fmt.Errorf("unsupported WASM section id %d", secID)
		}
		secSize, nextPos, err := readULEB128(wasmBytes, pos)
		if err != nil {
			return nil, errors.New("malformed WASM section size")
		}
		pos = nextPos
		if uint64(len(wasmBytes)-pos) < uint64(secSize) {
			return nil, errors.New("truncated WASM section")
		}
		sections = append(sections, wasmSection{id: secID, payload: wasmBytes[pos : pos+int(secSize)]})
		pos += int(secSize)
	}
	return sections, nil
}

func checkImportSection(payload []byte, netPol NetworkPolicy, extraAllowed map[string]struct{}) ([]string, error) {
	count, pos, err := readULEB128(payload, 0)
	if err != nil {
		return nil, errors.New("invalid import count")
	}
	imports := make([]string, 0, count)
	for i := uint32(0); i < count; i++ {
		modName, next, err := readWASMName(payload, pos)
		if err != nil {
			return nil, errors.New("invalid import module name")
		}
		fieldName, next, err := readWASMName(payload, next)
		if err != nil {
			return nil, errors.New("invalid import field name")
		}
		if next >= len(payload) {
			return nil, errors.New("truncated import descriptor")
		}
		kind := payload[next]
		next++
		next, err = skipImportDescriptor(payload, next, kind)
		if err != nil {
			return nil, err
		}
		pos = next

		full := modName + "." + fieldName
		if !isImportAllowed(modName, fieldName, netPol, extraAllowed) {
			return nil, fmt.Errorf("forbidden WASM import %s", full)
		}
		imports = append(imports, full)
	}
	return imports, nil
}

func isImportAllowed(modName, fieldName string, netPol NetworkPolicy, extraAllowed map[string]struct{}) bool {
	if modName == wasiSnapshotPreview1 {
		switch fieldName {
		case "fd_read", "fd_write", "fd_close", "fd_seek", "fd_tell", "fd_sync", "fd_datasync",
			"fd_fdstat_get", "fd_fdstat_set_flags", "fd_filestat_get", "fd_filestat_set_size",
			"fd_prestat_get", "fd_prestat_dir_name", "fd_readdir",
			"path_open", "path_filestat_get", "path_create_directory", "path_unlink_file", "path_remove_directory", "path_rename",
			"environ_sizes_get", "environ_get", "args_sizes_get", "args_get",
			"clock_res_get", "clock_time_get", "random_get", "proc_exit", "sched_yield", "poll_oneoff":
			return true
		default:
			return false
		}
	}
	if modName == vraxterHostModuleName {
		full := modName + "." + fieldName
		switch fieldName {
		case "http_request":
			_, listed := extraAllowed[full]
			return netPol.Mode == NetworkModeAllowlist || listed
		case "tcp_probe", "tls_probe":
			_, listed := extraAllowed[full]
			return netPol.AllowTCPProbe || listed
		default:
			return false
		}
	}
	return false
}

func checkTableSection(payload []byte) (uint32, uint32, error) {
	count, pos, err := readULEB128(payload, 0)
	if err != nil {
		return 0, 0, errors.New("invalid table count")
	}
	if count > maxWASMTableCount {
		return 0, 0, fmt.Errorf("module declares %d tables exceeding limit %d", count, maxWASMTableCount)
	}
	var maxSeen uint32
	for i := uint32(0); i < count; i++ {
		if pos >= len(payload) {
			return 0, 0, errors.New("truncated table reftype")
		}
		pos++ // reftype
		minVal, maxVal, hasMax, next, err := readLimitsMinMax(payload, pos)
		if err != nil {
			return 0, 0, err
		}
		pos = next
		if minVal > maxWASMTableElements {
			return 0, 0, fmt.Errorf("table initial size %d exceeds limit %d", minVal, maxWASMTableElements)
		}
		if minVal > maxSeen {
			maxSeen = minVal
		}
		if hasMax {
			if maxVal > maxWASMTableElements || maxVal < minVal {
				return 0, 0, fmt.Errorf("table max size %d exceeds limit %d", maxVal, maxWASMTableElements)
			}
			if maxVal > maxSeen {
				maxSeen = maxVal
			}
		}
	}
	return count, maxSeen, nil
}

func checkMemorySection(payload []byte, maxPages uint32) (uint32, error) {
	count, pos, err := readULEB128(payload, 0)
	if err != nil {
		return 0, errors.New("invalid memory count")
	}
	var maxInit uint32
	for i := uint32(0); i < count; i++ {
		initial, _, _, next, err := readLimitsMinMax(payload, pos)
		if err != nil {
			return 0, err
		}
		pos = next
		if initial > maxPages {
			return 0, fmt.Errorf("module declares %d initial memory pages exceeding manifest limit %d", initial, maxPages)
		}
		if initial > maxInit {
			maxInit = initial
		}
	}
	return maxInit, nil
}

func checkExportSection(payload []byte) ([]string, bool, error) {
	count, pos, err := readULEB128(payload, 0)
	if err != nil {
		return nil, false, errors.New("invalid export count")
	}
	exports := make([]string, 0, count)
	hasEntry := false
	for i := uint32(0); i < count; i++ {
		name, next, err := readWASMName(payload, pos)
		if err != nil {
			return nil, false, errors.New("invalid export name")
		}
		if name == fuelGlobalExportName || name == fuelExhaustedExport {
			return nil, false, fmt.Errorf("reserved fuel export name used by guest: %s", name)
		}
		if next >= len(payload) {
			return nil, false, errors.New("truncated export entry")
		}
		kind := payload[next]
		next++
		_, next, err = readULEB128(payload, next)
		if err != nil {
			return nil, false, errors.New("invalid export index")
		}
		pos = next
		exports = append(exports, name)
		if kind == 0x00 && (name == "_start" || name == "run") {
			hasEntry = true
		}
	}
	return exports, hasEntry, nil
}

func skipImportDescriptor(payload []byte, pos int, kind byte) (int, error) {
	switch kind {
	case 0x00:
		_, next, err := readULEB128(payload, pos)
		return next, err
	case 0x01:
		if pos >= len(payload) {
			return 0, errors.New("truncated table import")
		}
		_, _, _, next, err := readLimitsMinMax(payload, pos+1)
		return next, err
	case 0x02:
		_, _, _, next, err := readLimitsMinMax(payload, pos)
		return next, err
	case 0x03:
		if pos+2 > len(payload) {
			return 0, errors.New("truncated global import")
		}
		return pos + 2, nil
	default:
		return 0, fmt.Errorf("unknown import kind 0x%02x", kind)
	}
}

func readLimitsMinMax(buf []byte, pos int) (minVal, maxVal uint32, hasMax bool, nextPos int, err error) {
	if pos >= len(buf) {
		return 0, 0, false, 0, errors.New("truncated limits flags")
	}
	flags := buf[pos]
	pos++
	minVal, pos, err = readULEB128(buf, pos)
	if err != nil {
		return 0, 0, false, 0, err
	}
	if flags&0x01 != 0 {
		hasMax = true
		maxVal, pos, err = readULEB128(buf, pos)
		if err != nil {
			return 0, 0, false, 0, err
		}
	}
	return minVal, maxVal, hasMax, pos, nil
}

func readWASMName(buf []byte, pos int) (string, int, error) {
	length, next, err := readULEB128(buf, pos)
	if err != nil {
		return "", 0, err
	}
	if uint64(len(buf)-next) < uint64(length) {
		return "", 0, errors.New("truncated WASM name")
	}
	return string(buf[next : next+int(length)]), next + int(length), nil
}

func readULEB128(buf []byte, pos int) (uint32, int, error) {
	var result uint32
	var shift uint
	for i := 0; i < 5; i++ {
		if pos >= len(buf) {
			return 0, 0, errors.New("truncated LEB128")
		}
		b := buf[pos]
		pos++
		result |= uint32(b&0x7f) << shift
		if b&0x80 == 0 {
			return result, pos, nil
		}
		shift += 7
	}
	return 0, 0, errors.New("LEB128 overflow")
}
