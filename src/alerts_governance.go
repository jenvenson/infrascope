package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type AlertSilence struct {
	ID        string `json:"id"`
	Module    string `json:"module"`
	Target    string `json:"target"`
	Detail    string `json:"detail,omitempty"`
	Reason    string `json:"reason,omitempty"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at,omitempty"` // 空串表示永久静音
}

type WebhookHistoryRecord struct {
	ID            string `json:"id"`
	Time          string `json:"time"`
	Event         string `json:"event"` // scheduled_audit | test
	ChannelName   string `json:"channel_name"`
	WebhookType   string `json:"webhook_type"`
	TargetMasked  string `json:"target_masked,omitempty"`
	Title         string `json:"title"`
	Summary       string `json:"summary,omitempty"`
	Status        string `json:"status"` // 成功 | 失败
	Error         string `json:"error,omitempty"`
	AddedCount    int    `json:"added_count"`
	ResolvedCount int    `json:"resolved_count"`
}

const maxWebhookHistoryRecords = 200

var (
	alertSilenceMu sync.Mutex
	webhookHistMu  sync.Mutex
)

func genGovID(prefix string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%d-%s", prefix, time.Now().UnixMilli(), hex.EncodeToString(b[:]))
}

func alertSilencesPath() string {
	if strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, "data", "alert_silences.json")
}

func isAlertSilenceExpired(s AlertSilence, now time.Time) bool {
	exp := strings.TrimSpace(s.ExpiresAt)
	if exp == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, exp)
	if err != nil {
		if t2, err2 := time.Parse(time.RFC3339Nano, exp); err2 == nil {
			return !now.Before(t2)
		}
		return false
	}
	return !now.Before(t)
}

func loadAlertSilencesLocked() []AlertSilence {
	p := alertSilencesPath()
	if p == "" {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var list []AlertSilence
	if json.Unmarshal(b, &list) != nil {
		return nil
	}
	return list
}

func saveAlertSilencesLocked(list []AlertSilence) error {
	p := alertSilencesPath()
	if p == "" {
		return fmt.Errorf("未初始化数据目录")
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile0600(p, b)
}

func loadAlertSilences() []AlertSilence {
	alertSilenceMu.Lock()
	defer alertSilenceMu.Unlock()
	now := time.Now()
	all := loadAlertSilencesLocked()
	var active []AlertSilence
	changed := false
	for _, s := range all {
		if isAlertSilenceExpired(s, now) {
			changed = true
			continue
		}
		active = append(active, s)
	}
	if changed && alertSilencesPath() != "" {
		_ = saveAlertSilencesLocked(active)
	}
	if active == nil {
		return []AlertSilence{}
	}
	return active
}

func activeAlertSilences(now time.Time) []AlertSilence {
	alertSilenceMu.Lock()
	defer alertSilenceMu.Unlock()
	all := loadAlertSilencesLocked()
	out := make([]AlertSilence, 0, len(all))
	for _, s := range all {
		if !isAlertSilenceExpired(s, now) {
			out = append(out, s)
		}
	}
	return out
}

func addAlertSilence(module, target, detail, reason string, durationHours int) ([]AlertSilence, AlertSilence, error) {
	module = strings.TrimSpace(module)
	target = strings.TrimSpace(target)
	detail = strings.TrimSpace(detail)
	reason = strings.TrimSpace(reason)
	if module == "" || target == "" {
		return nil, AlertSilence{}, fmt.Errorf("模块名称与告警对象不能为空")
	}
	if strings.TrimSpace(home) == "" {
		return nil, AlertSilence{}, fmt.Errorf("未初始化数据目录")
	}

	now := time.Now()
	expiresAt := ""
	if durationHours > 0 {
		if durationHours > 24*365 {
			durationHours = 24 * 365
		}
		expiresAt = formatRFC3339CST(now.Add(time.Duration(durationHours) * time.Hour))
	}

	alertSilenceMu.Lock()
	defer alertSilenceMu.Unlock()
	all := loadAlertSilencesLocked()
	kept := make([]AlertSilence, 0, len(all)+1)
	for _, s := range all {
		if isAlertSilenceExpired(s, now) {
			continue
		}
		if s.Module == module && s.Target == target && s.Detail == detail {
			// 替换同键已有静音规则，避免重复堆积
			continue
		}
		kept = append(kept, s)
	}
	entry := AlertSilence{
		ID:        genGovID("sil"),
		Module:    module,
		Target:    target,
		Detail:    detail,
		Reason:    reason,
		CreatedAt: formatRFC3339CST(now),
		ExpiresAt: expiresAt,
	}
	kept = append([]AlertSilence{entry}, kept...)
	if err := saveAlertSilencesLocked(kept); err != nil {
		return nil, AlertSilence{}, err
	}
	return kept, entry, nil
}

func deleteAlertSilence(id string) ([]AlertSilence, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("缺少静音规则 ID")
	}
	if strings.TrimSpace(home) == "" {
		return nil, fmt.Errorf("未初始化数据目录")
	}
	alertSilenceMu.Lock()
	defer alertSilenceMu.Unlock()
	now := time.Now()
	all := loadAlertSilencesLocked()
	kept := make([]AlertSilence, 0, len(all))
	found := false
	for _, s := range all {
		if s.ID == id {
			found = true
			continue
		}
		if isAlertSilenceExpired(s, now) {
			continue
		}
		kept = append(kept, s)
	}
	if !found {
		return nil, fmt.Errorf("未找到静音规则：%s", id)
	}
	if err := saveAlertSilencesLocked(kept); err != nil {
		return nil, err
	}
	return kept, nil
}

func matchAlertSilence(f Finding, silences []AlertSilence, now time.Time) (AlertSilence, bool) {
	fMod := strings.TrimSpace(f.Module)
	fTgt := strings.TrimSpace(f.Target)
	fDet := strings.TrimSpace(f.Detail)
	for _, s := range silences {
		if isAlertSilenceExpired(s, now) {
			continue
		}
		if strings.TrimSpace(s.Module) != fMod || strings.TrimSpace(s.Target) != fTgt {
			continue
		}
		sDet := strings.TrimSpace(s.Detail)
		if sDet == "" || fDet == sDet || strings.Contains(fDet, sDet) {
			return s, true
		}
	}
	return AlertSilence{}, false
}

func splitFindingsBySilences(findings []Finding, silences []AlertSilence, now time.Time) (active, silenced []Finding) {
	for _, f := range findings {
		if _, ok := matchAlertSilence(f, silences, now); ok {
			silenced = append(silenced, f)
		} else {
			active = append(active, f)
		}
	}
	return active, silenced
}

func webhookHistoryPath() string {
	if strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, "data", "webhook_history.jsonl")
}

func loadWebhookHistoryLocked() []WebhookHistoryRecord {
	p := webhookHistoryPath()
	if p == "" {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var out []WebhookHistoryRecord
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec WebhookHistoryRecord
		if json.Unmarshal([]byte(line), &rec) == nil && rec.Time != "" {
			out = append(out, rec)
		}
	}
	return out
}

func appendWebhookHistory(rec WebhookHistoryRecord) {
	p := webhookHistoryPath()
	if p == "" {
		return
	}
	if strings.TrimSpace(rec.ID) == "" {
		rec.ID = genGovID("wh")
	}
	if strings.TrimSpace(rec.Time) == "" {
		rec.Time = formatRFC3339CST(time.Now())
	}
	if len([]rune(rec.Summary)) > 260 {
		rs := []rune(rec.Summary)
		rec.Summary = string(rs[:260]) + "…"
	}
	webhookHistMu.Lock()
	defer webhookHistMu.Unlock()
	recs := loadWebhookHistoryLocked()
	recs = append(recs, rec)
	if len(recs) > maxWebhookHistoryRecords {
		recs = recs[len(recs)-maxWebhookHistoryRecords:]
	}
	var buf strings.Builder
	for _, item := range recs {
		b, err := json.Marshal(item)
		if err != nil {
			continue
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	_ = atomicWriteFile0600(p, []byte(buf.String()))
}

func loadWebhookHistory(limit int) []WebhookHistoryRecord {
	if limit <= 0 || limit > maxWebhookHistoryRecords {
		limit = 50
	}
	webhookHistMu.Lock()
	recs := loadWebhookHistoryLocked()
	webhookHistMu.Unlock()
	if len(recs) == 0 {
		return []WebhookHistoryRecord{}
	}
	sort.SliceStable(recs, func(i, j int) bool {
		return recs[i].Time > recs[j].Time
	})
	if len(recs) > limit {
		recs = recs[:limit]
	}
	return recs
}
