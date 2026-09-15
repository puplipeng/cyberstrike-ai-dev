package database

import (
	"cyberstrike-ai/internal/testutil/testpostgres"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestAssetFrameworkAutoTags(t *testing.T) {
	db, err := openPostgres(testpostgres.DSN(t), "UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec(`CREATE TABLE assets(id TEXT PRIMARY KEY,host TEXT,domain TEXT,port INTEGER,protocol TEXT,title TEXT,server TEXT,tags_json TEXT);` + assetFrameworkSchema); err != nil {
		t.Fatal(err)
	}
	// Reinstallation is safe; evidence is local data and must survive upgrades.
	if _, err = db.Exec(`INSERT INTO asset_framework_evidence VALUES ('old.example',443,'HZero','framework','local report'),('app.example',443,'Casdoor','integration','local report');` + assetFrameworkSchema); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, host, domain, proto, title, tags string
		port                                   int
		want                                   string
	}{
		{"explicit", "web.example", "web.example", "https", "HZERO 登录", `["优先级:P1"]`, 443, `["优先级:P1","框架:HZero:指纹匹配"]`},
		{"history", "https://OLD.example:443/login", "", "https", "WAF", `[]`, 443, `["框架:HZero:历史报告"]`},
		{"hostname", "casdoor.dev.example", "casdoor.dev.example", "https", "404", `[]`, 443, `["框架:Casdoor:疑似"]`},
		{"association", "app.example", "app.example", "https", "Business", `[]`, 443, `["关联:Casdoor:历史报告"]`},
		{"not-srm", "srm.example", "srm.example", "https", "SRM nginx OAuth", `[]`, 443, `[]`},
		{"not-keyword-substring", "web.example", "web.example", "https", "myhzeroapp", `[]`, 443, `[]`},
		{"not-ssh", "old.example", "old.example", "ssh", "", `[]`, 443, `[]`},
		{"not-wrong-port", "old.example", "old.example", "https", "", `[]`, 8443, `[]`},
		{"not-generated-evidence", "web.example", "web.example", "https", "", `["框架:HZero:指纹匹配","note:Casdoor"]`, 443, `["note:Casdoor"]`},
		{"provider-fingerprint", "web.example", "web.example", "https", "", `["指纹:Casdoor"]`, 443, `["指纹:Casdoor","框架:Casdoor:指纹匹配"]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			for i := 0; i < 2; i++ {
				err = db.QueryRow(`INSERT INTO assets VALUES($1,$2,$3,$4,$5,$6,'',$7) ON CONFLICT(id) DO UPDATE SET title=excluded.title,tags_json=excluded.tags_json RETURNING tags_json`, tc.name, tc.host, tc.domain, tc.port, tc.proto, tc.title, tc.tags).Scan(&got)
				if err != nil {
					t.Fatal(err)
				}
				var actual, expected []string
				if err = json.Unmarshal([]byte(got), &actual); err != nil {
					t.Fatal(err)
				}
				if err = json.Unmarshal([]byte(tc.want), &expected); err != nil {
					t.Fatal(err)
				}
				if fmt.Sprint(actual) != fmt.Sprint(expected) {
					t.Fatalf("got %v want %v", actual, expected)
				}
			}
		})
	}
	var cleared string
	if err = db.QueryRow(`UPDATE assets SET title='nginx' WHERE id='explicit' RETURNING tags_json`).Scan(&cleared); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cleared, "HZero") || !strings.Contains(cleared, "优先级:P1") {
		t.Fatalf("stale tag or lost manual priority: %s", cleared)
	}
}

func TestAssetFrameworkTagBudget(t *testing.T) {
	tags := []string{}
	for i := 0; i < 30; i++ {
		tags = append(tags, fmt.Sprintf("tag%d", i))
	}
	tags = append(tags, "框架:HZero:历史报告", "框架:Casdoor:指纹匹配")
	if assetManualTagCount(tags) != 30 {
		t.Fatal("generated labels must not consume manual budget")
	}
	if assetManualTagCount(append(tags, "框架:HZero:invented")) != 31 {
		t.Fatal("only reserved labels are exempt")
	}
}

func TestAssetStatsPostgresPeriodsScopesAndUTCBoundaries(t *testing.T) {
	db, err := NewDB(testpostgres.DSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, id := range []string{"stats-owner", "stats-other"} {
		if _, err := db.Exec(`INSERT INTO rbac_users (id,username,display_name,password_hash,enabled,is_builtin,created_at,updated_at) VALUES ($1,$1,$1,'unused',1,0,$2,$2)`, id, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	assets := []*Asset{{Domain: "own.example.com"}, {Domain: "assigned.example.com"}, {Domain: "foreign.example.com"}}
	if _, err := db.UpsertAssets(assets, "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE assets SET owner_user_id='stats-other'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE assets SET owner_user_id='stats-owner' WHERE id=$1`, assets[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO rbac_resource_assignments (id,user_id,resource_type,resource_id,created_at) VALUES ('stats-assignment','stats-owner','asset',$1,$2)`, assets[1].ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, days := range []int{7, 30, 90} {
		t.Run(fmt.Sprint(days), func(t *testing.T) {
			start := time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, 1-days)
			// The instant is midnight UTC, represented with an explicit +08:00 offset.
			first := start.In(time.FixedZone("fixture", 8*60*60)).Format(time.RFC3339)
			if _, err := db.Exec(`UPDATE assets SET first_seen_at=$1,last_seen_at=$2,last_scan_at=''`, first, time.Now()); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`UPDATE assets SET last_scan_at=$1 WHERE id=$2`, time.Now(), assets[0].ID); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`UPDATE assets SET first_seen_at=$1,last_scan_at=NULL WHERE id=$2`, start.Add(-time.Second), assets[2].ID); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`DELETE FROM vulnerabilities`); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`INSERT INTO vulnerabilities (id,title,severity,created_at,owner_user_id) VALUES ('stats-own','own','high',$1,'stats-owner'),('stats-foreign','foreign','high',$1,'stats-other')`, first); err != nil {
				t.Fatal(err)
			}
			for _, scope := range []string{RBACScopeOwn, RBACScopeAssigned, RBACScopeAll} {
				stats, err := db.GetAssetStats(RBACListAccess{UserID: "stats-owner", Scope: scope}, days)
				if err != nil {
					t.Fatalf("scope %s: %v", scope, err)
				}
				wantTotal, wantRisks, wantNever := 2, 1, 1
				if scope == RBACScopeAll {
					wantTotal, wantRisks, wantNever = 3, 2, 2
				}
				if stats["total"] != wantTotal {
					t.Fatalf("scope %s total=%v", scope, stats["total"])
				}
				trend := stats["asset_trend"].([]map[string]interface{})
				if len(trend) != days || trend[0]["date"] != start.Format("2006-01-02") || trend[0]["added"] != 2 {
					t.Fatalf("scope %s bad UTC boundary: %#v", scope, trend[0])
				}
				risks := stats["risk_trend"].([]map[string]interface{})
				if len(risks) != days || risks[0]["high_risk"] != wantRisks {
					t.Fatalf("scope %s risk boundary: %#v", scope, risks[0])
				}
				coverage := stats["coverage"].(map[string]interface{})
				if coverage["scanned"] != 1 || coverage["never_scanned"] != wantNever {
					t.Fatalf("scope %s empty/null scan times: %#v", scope, coverage)
				}
			}
		})
	}
}

func TestAssetURLNormalizationAndValidation(t *testing.T) {
	db, err := NewDB(testpostgres.DSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	asset := &Asset{Host: "https://例子.测试/path", Tags: []string{" prod ", "prod"}}
	result, err := db.UpsertAssets([]*Asset{asset}, "")
	if err != nil || result.Created != 1 {
		t.Fatalf("URL asset was not created: result=%#v err=%v", result, err)
	}
	if asset.Domain != "xn--fsqu00a.xn--0zwm56d" || asset.Protocol != "https" || asset.Port != 443 {
		t.Fatalf("URL fields were not normalized: %#v", asset)
	}
	if len(asset.Tags) != 1 || asset.Tags[0] != "prod" {
		t.Fatalf("tags were not normalized: %#v", asset.Tags)
	}

	invalid := []*Asset{
		{IP: "999.1.1.1", Status: "active"},
		{Domain: "bad_domain.example", Status: "active"},
		{Domain: "example.com", Port: 70000, Status: "active"},
		{Domain: "example.com", Protocol: "HTTP 1.1", Status: "active"},
		{Domain: "example.com", Status: "deleted"},
	}
	for _, candidate := range invalid {
		if _, err := db.UpsertAssets([]*Asset{candidate}, ""); err == nil {
			t.Fatalf("invalid asset unexpectedly accepted: %#v", candidate)
		}
	}

	for _, host := range []string{"123", "not a formal target", "https://", "https://user:password@example.com"} {
		result, err := db.UpsertAssets([]*Asset{{Host: host}}, "")
		if err != nil || result.Created != 1 {
			t.Fatalf("opaque asset address %q was not accepted: result=%#v err=%v", host, result, err)
		}
	}
}

func TestAssetValidationRejectsOversizedTags(t *testing.T) {
	db, err := NewDB(testpostgres.DSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_, err = db.UpsertAssets([]*Asset{{Domain: "example.com", Tags: []string{strings.Repeat("x", 65)}}}, "")
	if err == nil || !strings.Contains(err.Error(), "标签") {
		t.Fatalf("expected tag validation error, got %v", err)
	}
}

func TestReconAssetIgnoresInvalidOptionalStructuredFields(t *testing.T) {
	db, err := NewDB(testpostgres.DSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	for i, source := range []string{"fofa", "quake", "zoomeye", "shodan"} {
		ip := fmt.Sprintf("203.0.113.%d", 59+i)
		asset := &Asset{
			Host:     "https://" + ip + ":8443",
			IP:       ip,
			Domain:   "provider_specific_invalid_domain_59",
			Port:     8443,
			Protocol: "https",
			Source:   source,
		}
		result, err := db.UpsertAssets([]*Asset{asset}, "")
		if err != nil || result.Created != 1 {
			t.Fatalf("%s asset with dirty optional domain was not created: result=%#v err=%v", source, result, err)
		}
		if asset.Domain != "" || asset.IP != ip {
			t.Fatalf("%s structured fields were not sanitized: %#v", source, asset)
		}
	}
}

func TestAssetUpsertDeduplicatesAndUpdates(t *testing.T) {
	db, err := NewDB(testpostgres.DSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	first := &Asset{Host: "https://example.com", Domain: "Example.COM", Port: 443, Protocol: "HTTPS", Title: "Old", Source: "fofa"}
	result, err := db.UpsertAssets([]*Asset{first}, "user-a")
	if err != nil || result.Created != 1 || result.Updated != 0 {
		t.Fatalf("first upsert = %#v, %v", result, err)
	}
	second := &Asset{Domain: "example.com", Port: 443, Protocol: "https", Title: "New", Server: "nginx", Source: "fofa"}
	result, err = db.UpsertAssets([]*Asset{second}, "user-a")
	if err != nil || result.Created != 0 || result.Updated != 1 {
		t.Fatalf("second upsert = %#v, %v", result, err)
	}
	assets, total, err := db.ListAssets(20, 0, AssetListFilter{}, RBACListAccess{Scope: RBACScopeAll})
	if err != nil || total != 1 || len(assets) != 1 {
		t.Fatalf("list assets total=%d len=%d err=%v", total, len(assets), err)
	}
	if assets[0].Title != "New" || assets[0].Server != "nginx" || assets[0].Protocol != "https" {
		t.Fatalf("asset not refreshed: %#v", assets[0])
	}
	stats, err := db.GetAssetStats(RBACListAccess{Scope: RBACScopeAll})
	if err != nil || stats["total"] != 1 {
		t.Fatalf("stats=%#v err=%v", stats, err)
	}
	coverage, ok := stats["coverage"].(map[string]interface{})
	if !ok || coverage["never_scanned"] != 1 || coverage["rate"] != 0 {
		t.Fatalf("coverage=%#v", stats["coverage"])
	}
	assetTrend, ok := stats["asset_trend"].([]map[string]interface{})
	if !ok || len(assetTrend) != 30 {
		t.Fatalf("asset trend=%#v", stats["asset_trend"])
	}
	riskTrend, ok := stats["risk_trend"].([]map[string]interface{})
	if !ok || len(riskTrend) != 30 {
		t.Fatalf("risk trend=%#v", stats["risk_trend"])
	}
}

func TestAssetAccessFiltersOwners(t *testing.T) {
	db, err := NewDB(testpostgres.DSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now()
	if _, err := db.Exec(`INSERT INTO rbac_users (id,username,display_name,password_hash,enabled,is_builtin,created_at,updated_at) VALUES ('user-a','user-a','User A','hash',1,0,$1,$2)`, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertAssets([]*Asset{{IP: "10.0.0.1", Port: 80, Protocol: "http"}}, "user-a"); err != nil {
		t.Fatal(err)
	}
	_, total, err := db.ListAssets(20, 0, AssetListFilter{}, RBACListAccess{UserID: "user-b", Scope: RBACScopeAssigned})
	if err != nil || total != 0 {
		t.Fatalf("unexpected cross-user assets: total=%d err=%v", total, err)
	}
	_, total, err = db.ListAssets(20, 0, AssetListFilter{}, RBACListAccess{UserID: "user-a", Scope: RBACScopeOwn})
	if err != nil || total != 1 {
		t.Fatalf("owner cannot list asset: total=%d err=%v", total, err)
	}
	assets, _, err := db.ListAssets(1, 0, AssetListFilter{}, RBACListAccess{UserID: "user-a", Scope: RBACScopeAssigned})
	if err != nil || len(assets) != 1 || !db.UserCanAccessResource("user-a", RBACScopeAssigned, "asset", assets[0].ID) {
		t.Fatalf("creator assignment missing: assets=%d err=%v", len(assets), err)
	}
	options, err := db.ListAssignableRBACResources("asset", "10.0.0.1", 10)
	if err != nil || len(options) != 1 {
		t.Fatalf("asset resource picker: options=%#v err=%v", options, err)
	}
	project, err := db.CreateProject(&Project{Name: "Alpha", Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetResourceOwner("project", project.ID, "user-b"); err != nil {
		t.Fatal(err)
	}
	asset := assets[0]
	asset.ProjectID = project.ID
	if err := db.UpdateAsset(asset.ID, asset, RBACListAccess{Scope: RBACScopeAll}); err != nil {
		t.Fatal(err)
	}
	projectAssets, total, err := db.ListAssets(20, 0, AssetListFilter{ProjectID: project.ID}, RBACListAccess{UserID: "user-b", Scope: RBACScopeOwn})
	if err != nil || total != 1 || len(projectAssets) != 1 || projectAssets[0].ProjectName != "Alpha" {
		t.Fatalf("project-bound asset access failed: total=%d assets=%#v err=%v", total, projectAssets, err)
	}
	if !db.UserCanAccessResource("user-b", RBACScopeOwn, "asset", asset.ID) {
		t.Fatal("project owner cannot access bound asset")
	}
}

func TestUpdateAssetsProjectIsAtomicAndScoped(t *testing.T) {
	db, err := NewDB(testpostgres.DSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	project, err := db.CreateProject(&Project{Name: "Batch Project", Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpsertAssets([]*Asset{
		{IP: "192.0.2.1", Port: 80, Protocol: "http"},
		{IP: "192.0.2.2", Port: 443, Protocol: "https"},
	}, "owner-a"); err != nil {
		t.Fatal(err)
	}
	assets, _, err := db.ListAssets(10, 0, AssetListFilter{}, RBACListAccess{Scope: RBACScopeAll})
	if err != nil || len(assets) != 2 {
		t.Fatalf("list assets: len=%d err=%v", len(assets), err)
	}
	ids := []string{assets[0].ID, assets[1].ID}
	updated, err := db.UpdateAssetsProject(ids, project.ID, RBACListAccess{UserID: "owner-a", Scope: RBACScopeOwn})
	if err != nil || updated != 2 {
		t.Fatalf("batch bind: updated=%d err=%v", updated, err)
	}
	for _, id := range ids {
		asset, err := db.GetAsset(id, RBACListAccess{Scope: RBACScopeAll})
		if err != nil || asset.ProjectID != project.ID {
			t.Fatalf("asset %s was not bound: asset=%#v err=%v", id, asset, err)
		}
	}

	if _, err := db.UpdateAssetsProject([]string{ids[0], "missing"}, "", RBACListAccess{Scope: RBACScopeAll}); err == nil {
		t.Fatal("partial batch update unexpectedly succeeded")
	}
	asset, err := db.GetAsset(ids[0], RBACListAccess{Scope: RBACScopeAll})
	if err != nil || asset.ProjectID != project.ID {
		t.Fatalf("failed batch changed an asset: asset=%#v err=%v", asset, err)
	}

	updated, err = db.UpdateAssetsProject(ids, "", RBACListAccess{Scope: RBACScopeAll})
	if err != nil || updated != 2 {
		t.Fatalf("batch unbind: updated=%d err=%v", updated, err)
	}
}

func TestAssetAdvancedFiltersAndBulkMetadata(t *testing.T) {
	db, err := NewDB(testpostgres.DSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	project, err := db.CreateProject(&Project{Name: "Production", Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	input := []*Asset{
		{ProjectID: project.ID, Domain: "critical.example.com", Port: 443, Protocol: "https", Country: "CN", ResponsiblePerson: "Alice", Department: "Security", BusinessSystem: "Portal", Environment: "production", Criticality: "critical", Tags: []string{"internet"}},
		{ProjectID: project.ID, Domain: "dev.example.com", Port: 8080, Protocol: "http", Country: "US", Environment: "development", Criticality: "low"},
	}
	if result, err := db.UpsertAssets(input, "", true); err != nil || result.Created != 2 {
		t.Fatalf("create assets: result=%#v err=%v", result, err)
	}
	conversation, err := db.CreateConversation("critical scan", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.MarkAssetScanned(input[0].ID, conversation.ID, "", "", RBACListAccess{Scope: RBACScopeAll}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateVulnerability(&Vulnerability{ConversationID: conversation.ID, Title: "critical finding", Severity: "critical", Target: input[0].Domain}); err != nil {
		t.Fatal(err)
	}

	minVulns := 1
	items, total, err := db.ListAssets(20, 0, AssetListFilter{
		Status: "active", RiskLevel: "critical", MinVulnerabilities: &minVulns,
		Country: "cn", Environment: "production", Criticality: "critical",
		SortBy: "vulnerability_count", SortOrder: "desc",
	}, RBACListAccess{Scope: RBACScopeAll})
	if err != nil || total != 1 || len(items) != 1 {
		t.Fatalf("advanced query: total=%d items=%#v err=%v", total, items, err)
	}
	if items[0].ResponsiblePerson != "Alice" || items[0].BusinessSystem != "Portal" || items[0].VulnerabilityCount != 1 {
		t.Fatalf("metadata did not round-trip: %#v", items[0])
	}

	status := "inactive"
	owner := "Bob"
	environment := "staging"
	updated, err := db.UpdateAssetsBulk([]string{input[0].ID, input[1].ID}, AssetBulkPatch{
		Status: &status, ResponsiblePerson: &owner, Environment: &environment,
		AddTags: []string{"review"}, RemoveTags: []string{"internet"},
	}, RBACListAccess{Scope: RBACScopeAll})
	if err != nil || updated != 2 {
		t.Fatalf("bulk update: updated=%d err=%v", updated, err)
	}
	for _, id := range []string{input[0].ID, input[1].ID} {
		item, err := db.GetAsset(id, RBACListAccess{Scope: RBACScopeAll})
		if err != nil {
			t.Fatal(err)
		}
		if item.Status != "inactive" || item.ResponsiblePerson != "Bob" || item.Environment != "staging" || len(item.Tags) != 1 || item.Tags[0] != "review" {
			t.Fatalf("unexpected bulk metadata: %#v", item)
		}
	}
}

func TestListAssetsForOperationAndBatchDelete(t *testing.T) {
	db, err := NewDB(testpostgres.DSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for i := 1; i <= 3; i++ {
		if _, err := db.UpsertAssets([]*Asset{{IP: "198.51.100." + strconv.Itoa(i), Port: 443, Protocol: "https", Tags: []string{"selected"}}}, "", true); err != nil {
			t.Fatal(err)
		}
	}
	items, total, err := db.ListAssetsForOperation(10, AssetListFilter{Tag: "selected"}, RBACListAccess{Scope: RBACScopeAll})
	if err != nil || total != 3 || len(items) != 3 {
		t.Fatalf("selection: total=%d len=%d err=%v", total, len(items), err)
	}
	ids := make([]string, 0, len(items))
	for _, item := range items {
		ids = append(ids, item.ID)
	}
	deleted, err := db.DeleteAssets(ids, RBACListAccess{Scope: RBACScopeAll})
	if err != nil || deleted != 3 {
		t.Fatalf("batch delete: deleted=%d err=%v", deleted, err)
	}
}

func TestMergeAssetsIsAtomic(t *testing.T) {
	db, err := NewDB(testpostgres.DSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	input := []*Asset{
		{Domain: "merge.example.com", Port: 80, Protocol: "http", Title: "Primary", Tags: []string{"one"}},
		{Domain: "merge.example.com", Port: 443, Protocol: "https", ResponsiblePerson: "Alice", Tags: []string{"two"}},
	}
	if _, err := db.UpsertAssets(input, "", true); err != nil {
		t.Fatal(err)
	}
	primary, err := db.GetAsset(input[0].ID, RBACListAccess{Scope: RBACScopeAll})
	if err != nil {
		t.Fatal(err)
	}
	primary.ResponsiblePerson = "Alice"
	primary.Tags = []string{"one", "two"}
	merged, err := db.MergeAssets(primary, []string{input[1].ID}, RBACListAccess{Scope: RBACScopeAll}, RBACListAccess{Scope: RBACScopeAll})
	if err != nil || merged != 1 {
		t.Fatalf("merge: merged=%d err=%v", merged, err)
	}
	items, total, err := db.ListAssets(10, 0, AssetListFilter{}, RBACListAccess{Scope: RBACScopeAll})
	if err != nil || total != 1 || len(items) != 1 || items[0].ResponsiblePerson != "Alice" || len(items[0].Tags) != 2 {
		t.Fatalf("unexpected merged asset: total=%d items=%#v err=%v", total, items, err)
	}

	before := items[0].Title
	items[0].Title = "Must roll back"
	if _, err := db.MergeAssets(items[0], []string{"missing"}, RBACListAccess{Scope: RBACScopeAll}, RBACListAccess{Scope: RBACScopeAll}); err == nil {
		t.Fatal("merge with missing duplicate unexpectedly succeeded")
	}
	after, err := db.GetAsset(items[0].ID, RBACListAccess{Scope: RBACScopeAll})
	if err != nil || after.Title != before {
		t.Fatalf("failed merge was not atomic: asset=%#v err=%v", after, err)
	}
}

func TestAssetScanLinkReturnsTimeAndRelatedVulnerabilities(t *testing.T) {
	db, err := NewDB(testpostgres.DSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if _, err := db.UpsertAssets([]*Asset{{IP: "192.0.2.10", Port: 443, Protocol: "https"}}, ""); err != nil {
		t.Fatal(err)
	}
	assets, _, err := db.ListAssets(10, 0, AssetListFilter{}, RBACListAccess{Scope: RBACScopeAll})
	if err != nil || len(assets) != 1 {
		t.Fatalf("list assets: len=%d err=%v", len(assets), err)
	}
	conv, err := db.CreateConversation("asset scan", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.MarkAssetScanned(assets[0].ID, conv.ID, "", "", RBACListAccess{Scope: RBACScopeAll}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateVulnerability(&Vulnerability{ConversationID: conv.ID, Title: "finding", Severity: "high", Target: "192.0.2.10"}); err != nil {
		t.Fatal(err)
	}
	linked, err := db.GetAsset(assets[0].ID, RBACListAccess{Scope: RBACScopeAll})
	if err != nil {
		t.Fatal(err)
	}
	if linked.LastScanAt == nil || linked.LastScanConversationID != conv.ID || linked.VulnerabilityCount != 1 || linked.RiskLevel != "high" {
		t.Fatalf("unexpected scan metadata: %#v", linked)
	}
	vulns, err := db.ListVulnerabilities(10, 0, VulnerabilityListFilter{ConversationID: conv.ID})
	if err != nil || len(vulns) != 1 {
		t.Fatalf("list linked vulnerabilities: len=%d err=%v", len(vulns), err)
	}
	vulns[0].Status = "fixed"
	if err := db.UpdateVulnerability(vulns[0].ID, vulns[0]); err != nil {
		t.Fatal(err)
	}
	resolved, err := db.GetAsset(assets[0].ID, RBACListAccess{Scope: RBACScopeAll})
	if err != nil {
		t.Fatal(err)
	}
	if resolved.VulnerabilityCount != 1 || resolved.RiskLevel != "normal" {
		t.Fatalf("resolved finding should remain in history without raising current risk: %#v", resolved)
	}
}

func TestAssetListFlexibleFiltersAndOldestScanPagination(t *testing.T) {
	db, err := NewDB(testpostgres.DSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	assets := []*Asset{
		{IP: "192.0.2.1", Port: 443, Protocol: "https", Source: "fofa", Tags: []string{"prod"}},
		{IP: "192.0.2.2", Port: 80, Protocol: "http", Source: "manual", Tags: []string{"prod", "legacy"}},
		{Domain: "never.example.com", Port: 443, Protocol: "https", Source: "manual", Tags: []string{"prod"}},
	}
	if _, err := db.UpsertAssets(assets, ""); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-90 * 24 * time.Hour).UTC()
	recent := time.Now().Add(-24 * time.Hour).UTC()
	if _, err := db.Exec(`UPDATE assets SET last_scan_at=$1 WHERE id=$2`, old, assets[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE assets SET last_scan_at=$1 WHERE id=$2`, recent, assets[1].ID); err != nil {
		t.Fatal(err)
	}

	access := RBACListAccess{Scope: RBACScopeAll}
	firstPage, total, err := db.ListAssets(2, 0, AssetListFilter{Tag: "prod", SortBy: "last_scan_at", SortOrder: "asc"}, access)
	if err != nil || total != 3 || len(firstPage) != 2 {
		t.Fatalf("oldest scan page: total=%d len=%d err=%v", total, len(firstPage), err)
	}
	if firstPage[0].ID != assets[2].ID || firstPage[0].LastScanAt != nil || firstPage[1].ID != assets[0].ID {
		t.Fatalf("expected never-scanned then oldest scanned asset, got %#v", firstPage)
	}
	secondPage, _, err := db.ListAssets(2, 2, AssetListFilter{Tag: "prod", SortBy: "last_scan_at", SortOrder: "asc"}, access)
	if err != nil || len(secondPage) != 1 || secondPage[0].ID != assets[1].ID {
		t.Fatalf("unexpected second page: %#v err=%v", secondPage, err)
	}

	never, total, err := db.ListAssets(20, 0, AssetListFilter{ScanState: "never"}, access)
	if err != nil || total != 1 || len(never) != 1 || never[0].ID != assets[2].ID {
		t.Fatalf("never-scanned filter: total=%d assets=%#v err=%v", total, never, err)
	}
	port := 443
	filtered, total, err := db.ListAssets(20, 0, AssetListFilter{Source: "fofa", Port: &port, LastScanBefore: &recent}, access)
	if err != nil || total != 1 || len(filtered) != 1 || filtered[0].ID != assets[0].ID {
		t.Fatalf("structured filters: total=%d assets=%#v err=%v", total, filtered, err)
	}
}
