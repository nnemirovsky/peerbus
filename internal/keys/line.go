package keys

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// parseKeyLine parses one public key in authorized_keys form,
// "<type> <base64> [comment]". Options (a line that starts with anything but
// a key type), several lines and trailing text that is not a comment are
// refused. It returns the key and its comment.
func parseKeyLine(line string) (ssh.PublicKey, string, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, "", errors.New("empty key")
	}
	if strings.ContainsAny(line, "\r\n") {
		return nil, "", errors.New("a key is one line")
	}
	key, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, "", fmt.Errorf("not an ssh public key: %w", err)
	}
	if len(options) > 0 {
		return nil, "", errors.New("key options are not supported")
	}
	if len(strings.TrimSpace(string(rest))) > 0 {
		return nil, "", errors.New("trailing text after the key")
	}
	return key, comment, nil
}

// formatKeyLine renders key and comment as "<type> <base64>[ comment]".
func formatKeyLine(key ssh.PublicKey, comment string) string {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	if comment != "" {
		line += " " + comment
	}
	return line
}
