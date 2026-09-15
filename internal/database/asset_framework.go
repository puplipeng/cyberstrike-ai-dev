package database

import (
	_ "embed"
	"regexp"
)

//go:embed asset_framework.sql
var assetFrameworkSchema string

var generatedFrameworkTag = regexp.MustCompile(`^(框架:(HZero|Casdoor):(指纹匹配|历史报告|疑似)|关联:Casdoor:历史报告)$`)

func assetManualTagCount(tags []string) int {
	n := 0
	for _, tag := range tags {
		if !generatedFrameworkTag.MatchString(tag) {
			n++
		}
	}
	return n
}

// A database trigger also covers asset-monitor SQL writes and subsequent imports.
// Classification changes tags only, never risk, priority, ownership or timestamps.
func (db *DB) initAssetFrameworkSchema() error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(assetFrameworkSchema); err != nil {
		return err
	}
	return tx.Commit()
}
