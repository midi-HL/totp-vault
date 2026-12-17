package main

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"
)

var columns = []string{"name", "url", "username", "password", "note"}
var errCSV = errors.New("请选择 UTF-8 的 Google 密码 CSV，须含 password 列")

// parseCSV keeps parsing row-by-row so a valid CSV with an irregular row (for
// example Chrome rows missing an optional field) does not reject later rows.
// Syntax errors that make CSV record boundaries unknowable still reject that
// file before anything is committed.
func parseCSV(data string) ([]record, error) {
	if !utf8.ValidString(data) {
		return nil, errCSV
	}
	rows, _, _, err := parseCSVRows(strings.NewReader(data))
	return rows, err
}

func parseCSVRows(input io.Reader) ([]record, []string, int, error) {
	rd := csv.NewReader(input)
	rd.FieldsPerRecord = -1
	rd.ReuseRecord = false
	header, err := rd.Read()
	if err != nil || len(header) == 0 || len(header) > 64 {
		return nil, nil, 0, errCSV
	}
	for _, field := range header {
		if !utf8.ValidString(field) {
			return nil, nil, 0, errCSV
		}
	}
	index := map[string]int{}
	for i, s := range header {
		key := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(s, "\ufeff")))
		if key == "" {
			continue
		}
		if _, ok := index[key]; ok {
			return nil, nil, 0, errCSV
		}
		index[key] = i
	}
	if _, ok := index["password"]; !ok {
		return nil, nil, 0, errCSV
	}
	var records []record
	var issues []string
	invalid := 0
	rowNumber := 0
	for {
		row, readErr := rd.Read()
		if readErr == io.EOF {
			break
		}
		rowNumber++
		if readErr != nil {
			return nil, nil, invalid, fmt.Errorf("第 %d 条记录的 CSV 格式无效，本文件未导入", rowNumber)
		}
		for _, field := range row {
			if !utf8.ValidString(field) {
				return nil, nil, invalid, fmt.Errorf("第 %d 条记录不是 UTF-8 编码，本文件未导入", rowNumber)
			}
		}
		get := func(key string) string {
			if i, ok := index[key]; ok && i < len(row) {
				return row[i]
			}
			return ""
		}
		r := record{Name: get("name"), URL: get("url"), Username: get("username"), Password: get("password"), Note: get("note")}
		if strings.TrimSpace(r.Name) == "" {
			r.Name = r.URL
			if strings.TrimSpace(r.Name) == "" {
				r.Name = r.Username
			}
			if len(r.Name) > maxNameBytes {
				if u, parseErr := url.Parse(r.URL); parseErr == nil && u.Hostname() != "" {
					r.Name = u.Hostname()
				}
			}
		}
		// Ignore columns Chrome may add in the future. Rows shorter than the
		// header are already padded by get() with empty optional values.
		if !r.valid() {
			invalid++
			if len(issues) < 20 {
				issues = append(issues, fmt.Sprintf("第 %d 条记录缺少必填内容或字段超长，已跳过", rowNumber))
			}
			continue
		}
		records = append(records, r)
	}
	if rowNumber == 0 {
		return nil, issues, invalid, errNoRows
	}
	return records, issues, invalid, nil
}

func accountKey(r record) string {
	user := strings.TrimSpace(r.Username)
	// Without a username there is not enough evidence to safely identify two
	// logins as the same account. Keep both rather than silently discard one.
	if user == "" {
		return ""
	}
	site := strings.TrimSpace(r.URL)
	if site != "" {
		parsed, err := url.Parse(site)
		if err == nil && parsed.Hostname() != "" {
			host := strings.ToLower(strings.TrimPrefix(parsed.Hostname(), "www."))
			port := parsed.Port()
			if (parsed.Scheme == "http" && port == "80") || (parsed.Scheme == "https" && port == "443") {
				port = ""
			}
			if port != "" {
				host += ":" + port
			}
			site = host
		} else {
			site = strings.ToLower(site)
		}
	} else {
		site = strings.ToLower(strings.TrimSpace(r.Name))
	}
	// Usernames remain case-sensitive. Some services treat letter case as
	// significant, so case-folding could silently merge distinct accounts.
	return site + "\x00" + user
}

// importCSV remains for API compatibility. Importing several files is a
// single transaction, with duplicates compared by site and account identity.
func (v *vault) importCSV(data string) (object, error) {
	return v.importCSVFiles([]string{data})
}

func (v *vault) importCSVFiles(files []string) (object, error) {
	if len(files) == 0 {
		return nil, errors.New("请选择至少一个 CSV 文件")
	}
	readers := make([]io.Reader, 0, len(files))
	for fileIndex, data := range files {
		if !utf8.ValidString(data) {
			return nil, fmt.Errorf("第 %d 个文件不是 UTF-8 编码，本次没有导入", fileIndex+1)
		}
		readers = append(readers, strings.NewReader(data))
	}
	return v.importCSVReaders(readers)
}

// importCSVReaders parses each uploaded file one row at a time. The validated
// records are retained only because the encrypted vault is itself an in-memory
// state snapshot. Raw CSV contents are never copied into a JSON request string.
func (v *vault) importCSVReaders(files []io.Reader) (object, error) {
	if len(files) == 0 {
		return nil, errors.New("请选择至少一个 CSV 文件")
	}
	var rows []record
	var issues []string
	invalid := 0
	for fileIndex, input := range files {
		fileRows, fileIssues, fileInvalid, err := parseCSVRows(input)
		if err != nil && !errors.Is(err, errNoRows) {
			return nil, fmt.Errorf("第 %d 个文件：%w，本次没有导入", fileIndex+1, err)
		}
		invalid += fileInvalid
		for _, issue := range fileIssues {
			if len(issues) < 20 {
				issues = append(issues, fmt.Sprintf("文件 %d：%s", fileIndex+1, issue))
			}
		}
		rows = append(rows, fileRows...)
	}
	return v.importCSVRecords(rows, issues, invalid, len(files))
}

func (v *vault) importCSVRecords(rows []record, issues []string, invalid, fileCount int) (object, error) {
	seen := make(map[string]struct{}, len(v.s.Items)+len(rows))
	next := v.s
	for _, item := range next.Items {
		r, err := v.reveal(item)
		if err != nil {
			return nil, err
		}
		if key := accountKey(r); key != "" {
			seen[key] = struct{}{}
		}
	}
	next.Items = slices.Clip(next.Items)
	added, duplicates := 0, 0
	for _, row := range rows {
		key := accountKey(row)
		if key != "" {
			if _, ok := seen[key]; ok {
				duplicates++
				continue
			}
			seen[key] = struct{}{}
		}
		next.Items = append(next.Items, v.seal(token(), row))
		added++
	}
	if added == 0 {
		return object{"added": 0, "duplicates": duplicates, "skipped": invalid + duplicates, "issues": issues, "files": fileCount}, nil
	}
	if err := v.save(next); err != nil {
		return nil, err
	}
	return object{"added": added, "duplicates": duplicates, "skipped": invalid + duplicates, "issues": issues, "files": fileCount}, nil
}

func (v *vault) exportCSV() (object, error) {
	var b strings.Builder
	w := csv.NewWriter(&b)
	if err := w.Write(columns); err != nil {
		return nil, errStorage
	}
	for _, item := range v.s.Items {
		r, err := v.reveal(item)
		if err != nil {
			return nil, err
		}
		if err = w.Write([]string{r.Name, r.URL, r.Username, r.Password, r.Note}); err != nil {
			return nil, errStorage
		}
	}
	w.Flush()
	if w.Error() != nil {
		return nil, errStorage
	}
	return object{"csv": b.String(), "count": len(v.s.Items)}, nil
}

var errNoRows = errors.New("文件中没有可导入的记录")
