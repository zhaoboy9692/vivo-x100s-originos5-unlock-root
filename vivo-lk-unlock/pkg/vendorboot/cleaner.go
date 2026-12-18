package vendorboot

import (
	"fmt"
	"strings"
)

var compSuffixes = []string{".gz", ".xz", ".zst", ".lz4"}

type CleanReport struct {
	Changed        bool
	RemovedModules []string
	UpdatedIndexes []string
}

func normalizeModName(s string) string {
	return strings.ToLower(strings.ReplaceAll(s, "-", "_"))
}

func isSupportedModuleIndex(base string) bool {
	switch base {
	case "modules.dep", "modules.softdep", "modules.alias",
		"modules.options", "modules.blocklist", "modules.load", "modules.order":
		return true
	default:
		return strings.HasPrefix(base, "modules.load.")
	}
}

func isTargetModule(raw string, targets map[string]bool, requireKo bool) bool {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, ":,")
	if idx := strings.LastIndexByte(s, '/'); idx >= 0 {
		s = s[idx+1:]
	}
	for _, suf := range compSuffixes {
		if strings.HasSuffix(s, suf) {
			s = strings.TrimSuffix(s, suf)
			break
		}
	}
	if strings.HasSuffix(s, ".ko") {
		s = strings.TrimSuffix(s, ".ko")
	} else if requireKo {
		return false
	}
	if s == "" {
		return false
	}
	return targets[normalizeModName(s)]
}

// CleanCpioModules 从 CPIO 归档中移除目标内核模块 (如 vr, vklp) 并同步清洗 8 类模块索引
func CleanCpioModules(cpioRaw []byte, targetNames []string) ([]byte, *CleanReport, error) {
	targets := make(map[string]bool, len(targetNames))
	for _, t := range targetNames {
		t = strings.TrimSpace(t)
		if t != "" {
			targets[normalizeModName(t)] = true
		}
	}
	if len(targets) == 0 {
		return nil, nil, fmt.Errorf("at least one target module name is required")
	}

	arc, err := ParseCpio(cpioRaw)
	if err != nil {
		return nil, nil, err
	}

	rep := &CleanReport{}
	kept := make([]*CpioEntry, 0, len(arc.Entries))

	for _, entry := range arc.Entries {
		p := entry.NormalizedPath
		if strings.HasPrefix(p, "lib/modules/") {
			if isTargetModule(p, targets, true) {
				rep.RemovedModules = append(rep.RemovedModules, entry.Path)
				rep.Changed = true
				continue
			}
			base := p[strings.LastIndexByte(p, '/')+1:]
			if isSupportedModuleIndex(base) && entry.IsRegularFile() {
				updated, changed := rewriteModuleIndex(base, entry.Data, targets)
				if changed {
					entry.Data = updated
					rep.UpdatedIndexes = append(rep.UpdatedIndexes, entry.Path)
					rep.Changed = true
				}
			}
		}
		kept = append(kept, entry)
	}

	if !rep.Changed {
		return cpioRaw, rep, nil
	}
	arc.Entries = kept
	return arc.Marshal(), rep, nil
}

func rewriteModuleIndex(indexName string, content []byte, targets map[string]bool) ([]byte, bool) {
	text := string(content)
	hasBOM := strings.HasPrefix(text, "\uFEFF")
	if hasBOM {
		text = strings.TrimPrefix(text, "\uFEFF")
	}

	var sb strings.Builder
	if hasBOM {
		sb.WriteString("\uFEFF")
	}
	changed := false
	i := 0
	for i < len(text) {
		end := i
		for end < len(text) && text[end] != '\r' && text[end] != '\n' {
			end++
		}
		line := text[i:end]
		nlEnd := end
		if nlEnd < len(text) && text[nlEnd] == '\r' {
			nlEnd++
		}
		if nlEnd < len(text) && text[nlEnd] == '\n' {
			nlEnd++
		}
		newline := text[end:nlEnd]

		newLine, keep := rewriteIndexLine(indexName, line, targets)
		if !keep || newLine != line {
			changed = true
		}
		if keep {
			sb.WriteString(newLine)
			sb.WriteString(newline)
		}
		i = nlEnd
	}
	if !changed {
		return nil, false
	}
	return []byte(sb.String()), true
}

func rewriteIndexLine(indexName, line string, targets map[string]bool) (string, bool) {
	hashIdx := strings.IndexByte(line, '#')
	code := line
	comment := ""
	if hashIdx >= 0 {
		code = line[:hashIdx]
		comment = line[hashIdx:]
	}
	fields := strings.Fields(code)
	if len(fields) == 0 {
		return line, true
	}

	dropOrComment := func() (string, bool) {
		if hashIdx < 0 {
			return "", false
		}
		ws := len(line) - len(strings.TrimLeft(line, " \t"))
		if ws > hashIdx {
			ws = hashIdx
		}
		return line[:ws] + comment, true
	}

	switch indexName {
	case "modules.dep":
		colon := strings.IndexByte(code, ':')
		if colon < 0 {
			return line, true
		}
		lhs := code[:colon]
		if isTargetModule(lhs, targets, false) {
			return dropOrComment()
		}
		deps := strings.Fields(code[colon+1:])
		var keptDeps []string
		modified := false
		for _, d := range deps {
			if isTargetModule(d, targets, false) {
				modified = true
			} else {
				keptDeps = append(keptDeps, d)
			}
		}
		if !modified {
			return line, true
		}
		rebuilt := lhs + ":"
		if len(keptDeps) > 0 {
			rebuilt += " " + strings.Join(keptDeps, " ")
		}
		if comment != "" {
			rebuilt += " " + comment
		}
		return rebuilt, true

	case "modules.softdep":
		if len(fields) >= 2 && isTargetModule(fields[1], targets, false) {
			return dropOrComment()
		}
		var kept []string
		modified := false
		for _, f := range fields {
			if f != "softdep" && f != "pre:" && f != "post:" && isTargetModule(f, targets, false) {
				modified = true
			} else {
				kept = append(kept, f)
			}
		}
		if !modified {
			return line, true
		}
		rebuilt := strings.Join(kept, " ")
		if comment != "" {
			rebuilt += " " + comment
		}
		return rebuilt, true

	case "modules.alias":
		if fields[0] == "alias" && isTargetModule(fields[len(fields)-1], targets, false) {
			return dropOrComment()
		}
	case "modules.options", "modules.blocklist":
		if len(fields) >= 2 && isTargetModule(fields[1], targets, false) {
			return dropOrComment()
		}
	default:
		isLoad := indexName == "modules.load" || strings.HasPrefix(indexName, "modules.load.")
		if isLoad || indexName == "modules.order" {
			mod := fields[0]
			vklpDep := isLoad && targets["vklp"] && isTargetModule(mod, map[string]bool{"vklp_smaps_rollup": true}, false)
			if isTargetModule(mod, targets, false) || vklpDep {
				return dropOrComment()
			}
		}
	}
	return line, true
}
