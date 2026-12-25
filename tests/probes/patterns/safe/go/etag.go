package names

import (
	"crypto/md5"
	"encoding/hex"
	"os"
)

func iconName(url string) string {
	return "icons/" + Checksum(url) + ".png"
}

func Checksum(text string) string {
	hasher := md5.New()
	hasher.Write([]byte(text))
	return hex.EncodeToString(hasher.Sum(nil))
}

func exists(url string) bool { _, err := os.Stat(iconName(url)); return err == nil }
