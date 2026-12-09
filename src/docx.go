package main

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"
)

func docx(r Report) ([]byte, error) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	var d strings.Builder
	d.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>`)

	escapeXML := func(s string) string {
		cleaned := strings.Map(func(ch rune) rune {
			if ch < 32 && ch != '\n' && ch != '\t' && ch != '\r' {
				return -1
			}
			return ch
		}, s)
		var x bytes.Buffer
		xml.EscapeText(&x, []byte(cleaned))
		return x.String()
	}

	para := func(s string, bold bool) {
		d.WriteString(`<w:p><w:r><w:rPr><w:rFonts w:ascii="Arial" w:eastAsia="Microsoft YaHei"/>`)
		if bold {
			d.WriteString(`<w:b/><w:sz w:val="26"/>`)
		} else {
			d.WriteString(`<w:sz w:val="20"/>`)
		}
		d.WriteString(`</w:rPr><w:t xml:space="preserve">`)
		d.WriteString(escapeXML(s))
		d.WriteString(`</w:t></w:r></w:p>`)
	}

	writeTable := func(cols []string, rows []Row) {
		if len(cols) == 0 || len(rows) == 0 {
			para("暂无记录。", false)
			return
		}
		const totalWidth = 9638
		colW := totalWidth / len(cols)
		d.WriteString(`<w:tbl><w:tblPr>`)
		fmt.Fprintf(&d, `<w:tblW w:w="%d" w:type="dxa"/>`, totalWidth)
		d.WriteString(`<w:tblBorders><w:top w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/><w:left w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/><w:bottom w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/><w:right w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/><w:insideH w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/><w:insideV w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/></w:tblBorders>`)
		d.WriteString(`<w:tblCellMar><w:top w:w="60" w:type="dxa"/><w:left w:w="90" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:right w:w="90" w:type="dxa"/></w:tblCellMar><w:tblLayout w:type="fixed"/></w:tblPr><w:tblGrid>`)
		for range cols {
			fmt.Fprintf(&d, `<w:gridCol w:w="%d"/>`, colW)
		}
		d.WriteString(`</w:tblGrid>`)

		writeCell := func(txt, fill string, bold bool) {
			d.WriteString(`<w:tc><w:tcPr>`)
			fmt.Fprintf(&d, `<w:tcW w:w="%d" w:type="dxa"/>`, colW)
			if fill != "" {
				fmt.Fprintf(&d, `<w:shd w:val="clear" w:color="auto" w:fill="%s"/>`, fill)
			}
			d.WriteString(`</w:tcPr><w:p><w:pPr><w:spacing w:before="20" w:after="20"/></w:pPr><w:r><w:rPr><w:rFonts w:ascii="Arial" w:eastAsia="Microsoft YaHei"/>`)
			if bold {
				d.WriteString(`<w:b/>`)
			}
			d.WriteString(`<w:sz w:val="18"/></w:rPr><w:t xml:space="preserve">`)
			d.WriteString(escapeXML(txt))
			d.WriteString(`</w:t></w:r></w:p></w:tc>`)
		}

		d.WriteString(`<w:tr><w:trPr><w:tblHeader/><w:cantSplit/></w:trPr>`)
		for _, k := range cols {
			writeCell(k, "E8EEF4", true)
		}
		d.WriteString(`</w:tr>`)

		for ri, row := range rows {
			d.WriteString(`<w:tr><w:trPr><w:cantSplit/></w:trPr>`)
			fill := ""
			if ri%2 == 1 {
				fill = "F8FAFC"
			}
			for _, k := range cols {
				writeCell(row[k], fill, false)
			}
			d.WriteString(`</w:tr>`)
		}
		d.WriteString(`</w:tbl><w:p/>`)
	}

	para("InfraScope 服务器基础设施巡检报告", true)
	para("主机："+r.Host+"  时间："+formatTimeStrCST(r.Time)+"  耗时："+r.Duration, false)
	para("风险与整改建议", true)
	if len(r.Findings) == 0 {
		para("未发现已确认异常；详见各模块采集状态。", false)
	} else {
		fCols := []string{"级别", "模块", "目标", "详情与建议"}
		fRows := make([]Row, 0, len(r.Findings))
		for _, x := range r.Findings {
			fRows = append(fRows, Row{
				"级别":    x.Level,
				"模块":    x.Module,
				"目标":    x.Target,
				"详情与建议": x.Detail + "；建议：" + x.Advice,
			})
		}
		writeTable(fCols, fRows)
	}

	for _, s := range reportExportSections(r) {
		para(s.Name+" · "+s.State, true)
		if s.Note != "" {
			para(s.Note, false)
		}
		writeTable(s.Columns, s.Rows)
	}

	d.WriteString(`<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134"/></w:sectPr></w:body></w:document>`)
	for n, v := range map[string]string{
		"[Content_Types].xml": `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.relationships+xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`,
		"_rels/.rels":         `<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`,
		"word/document.xml":   d.String(),
	} {
		w, e := z.Create(n)
		if e != nil {
			return nil, e
		}
		if _, e = fmt.Fprint(w, v); e != nil {
			return nil, e
		}
	}
	if e := z.Close(); e != nil {
		return nil, e
	}
	return b.Bytes(), nil
}
