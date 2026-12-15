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

const maxItems = 10000
const maxCSV = 5 << 20
const maxCSVRows = 3000

var columns = []string{"name", "url", "username", "password", "note"}
var errCSV = errors.New("请选择 UTF-8 的 Google 密码 CSV，须含 url、username、password 列")
var errCSVSize = errors.New("单次导入最多 5 MiB、3,000 条，请分批导入")

func parseCSV(data string) ([]record, error) {
	if len(data) > maxCSV {
		return nil, errCSVSize
	}
	if !utf8.ValidString(data) {
		return nil, errCSV
	}
	rd := csv.NewReader(strings.NewReader(strings.TrimPrefix(data, "\ufeff")))
	header, err := rd.Read()
	if err != nil || len(header) > 32 {
		return nil, errCSV
	}
	index := map[string]int{}
	for i, s := range header {
		key := strings.ToLower(strings.TrimSpace(s))
		if _, ok := index[key]; ok {
			return nil, errCSV
		}
		index[key] = i
	}
	for _, name := range columns[1:4] {
		if _, ok := index[name]; !ok {
			return nil, errCSV
		}
	}
	var records []record
	for {
		row, err := rd.Read()
		if err == io.EOF {
			break
		}
		if len(records) >= maxCSVRows {
			return nil, errCSVSize
		}
		if err != nil {
			return nil, fmt.Errorf("第 %d 条记录的 CSV 格式无效，未导入任何记录", len(records)+1)
		}
		get := func(key string) string {
			if i, ok := index[key]; ok {
				return row[i]
			}
			return ""
		}
		r := record{get("name"), get("url"), get("username"), get("password"), get("note")}
		if strings.TrimSpace(r.Name) == "" {
			r.Name = r.URL
			// Chrome may export long login URLs without a display name.
			// Keep the complete URL and use its host if it exceeds the name limit.
			if len(r.Name) > maxNameBytes {
				if u, err := url.Parse(r.URL); err == nil && u.Hostname() != "" {
					r.Name = u.Hostname()
				}
			}
		}
		if !r.valid() {
			return nil, fmt.Errorf("第 %d 条记录内容无效，未导入任何记录", len(records)+1)
		}
		records = append(records, r)
	}
	if len(records) == 0 {
		return nil, errors.New("文件中没有可导入的记录")
	}
	return records, nil
}
func (v *vault) importCSV(data string) (object, error) {
	rows, err := parseCSV(data)
	if err != nil {
		return nil, err
	}
	seen := make(map[record]bool)
	next := v.s
	for _, item := range next.Items {
		r, err := v.reveal(item)
		if err != nil {
			return nil, err
		}
		seen[r] = true
	}
	next.Items = slices.Clip(next.Items)
	added := 0
	for _, row := range rows {
		if seen[row] {
			continue
		}
		if len(next.Items) >= maxItems {
			return nil, errSize
		}
		next.Items = append(next.Items, v.seal(token(), row))
		seen[row] = true
		added++
	}
	return object{"added": added, "skipped": len(rows) - added}, v.save(next)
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
