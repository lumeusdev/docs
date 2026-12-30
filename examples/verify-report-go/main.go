// Command lumeus-verify-report checks signed reports and corrections of the
// Lumeus RWA API without a network. Standard library only.
//
//	curl -fsS https://api.lumeus.dev/v1/rwa/methods > keys.json    # once; keep it
//	go run . keys.json report.json [report.csv]
//	go run . --corrections keys.json corrections.json       # a page of GET /v1/rwa/corrections
//
// What the file must be is yours to say. The program never guesses it from the file, and
// it fails when there was nothing to check.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
)

const (
	reportType     = "application/vnd.lumeus.rwa.report.v1+json"
	correctionType = "application/vnd.lumeus.rwa.correction.v1+json"
)

// Key is one of the "keys" of GET /v1/rwa/methods.
type Key struct {
	ID        string `json:"key_id"`
	Algorithm string `json:"algorithm"`
	Public    []byte `json:"public_key"` // base64 in the JSON
	Status    string `json:"status"`
}

func publicKey(keys []Key, id string) (ed25519.PublicKey, error) {
	for _, k := range keys {
		if k.ID != id {
			continue
		}
		sum := sha256.Sum256(k.Public)
		switch {
		case k.Algorithm != "Ed25519":
			return nil, errors.New("unknown_algorithm")
		case k.Status != "current" && k.Status != "retired":
			return nil, errors.New("revoked_key")
		case len(k.Public) != ed25519.PublicKeySize || id != "ed25519-"+hex.EncodeToString(sum[:8]):
			return nil, errors.New("wrong_key_id")
		}
		return k.Public, nil
	}
	return nil, errors.New("unknown_key")
}

// VerifyStatement checks one signature. Signed is: DSSEv1, length of the type,
// type, length of the statement, statement. The statement must be the bytes as
// they were received, never written again.
func VerifyStatement(statement []byte, payloadType, keyID, signature string, keys []Key, expectedType string) error {
	if payloadType != expectedType {
		return errors.New("wrong_payload_type")
	}
	key, err := publicKey(keys, keyID)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	message := fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(statement), statement)
	if err != nil || !ed25519.Verify(key, []byte(message), sig) {
		return errors.New("wrong_signature")
	}
	return nil
}

// Report is what the program reads of a statement. The statement has more.
type Report struct {
	Asset struct {
		ID string `json:"id"`
	} `json:"asset"`
	Ledger      int64  `json:"ledger"`
	Rows        int    `json:"rows"`
	RowsSHA256  string `json:"rows_sha256"`
	CSVSHA256   string `json:"csv_sha256"`
	DataVersion int64  `json:"data_version"`
}

// VerifyReport checks a report file: one row per line, then the statement, then
// the signature. csv may be nil.
func VerifyReport(data []byte, keys []Key, csv []byte) (r Report, err error) {
	notReport := errors.New("not_a_report_file")
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	n := len(lines)
	if n < 4 || string(lines[0]) != `{"rows":[` || string(lines[n-3]) != "]," {
		return r, notReport
	}
	statement, ok1 := cut(lines[n-2], `"statement":`, ",")
	envelope, ok2 := cut(lines[n-1], `"signature":`, "}")
	if !ok1 || !ok2 {
		return r, notReport
	}
	var signed *struct {
		KeyID       string `json:"key_id"`
		PayloadType string `json:"payload_type"`
		Signature   string `json:"signature"`
	}
	if err := json.Unmarshal(envelope, &signed); err != nil {
		return r, notReport
	}
	if signed == nil { // exports have no signature
		return r, errors.New("not_signed")
	}
	if err := VerifyStatement(statement, signed.PayloadType, signed.KeyID, signed.Signature, keys, reportType); err != nil {
		return r, err
	}
	if err := json.Unmarshal(statement, &r); err != nil {
		return r, notReport
	}
	rows, hash := lines[1:n-3], sha256.New()
	for i, row := range rows {
		if i < len(rows)-1 {
			var ok bool
			if row, ok = bytes.CutSuffix(row, []byte(",")); !ok {
				return r, notReport
			}
		}
		hash.Write(row)
		hash.Write([]byte("\n"))
	}
	if len(rows) != r.Rows || hex.EncodeToString(hash.Sum(nil)) != r.RowsSHA256 {
		return r, errors.New("rows_do_not_match")
	}
	if csv != nil {
		if sum := sha256.Sum256(csv); hex.EncodeToString(sum[:]) != r.CSVSHA256 {
			return r, errors.New("csv_does_not_match")
		}
	}
	return r, nil
}

func cut(line []byte, prefix, suffix string) ([]byte, bool) {
	line, ok1 := bytes.CutPrefix(line, []byte(prefix))
	line, ok2 := bytes.CutSuffix(line, []byte(suffix))
	return line, ok1 && ok2
}

// Correction is a record of GET /v1/rwa/corrections. Read the facts from Statement: the
// fields around it are not signed.
type Correction struct {
	Statement   string `json:"statement"`
	PayloadType string `json:"payload_type"`
	KeyID       string `json:"key_id"`
	Signature   string `json:"signature"`
}

// VerifyCorrection checks one correction.
func VerifyCorrection(c Correction, keys []Key) error {
	return VerifyStatement([]byte(c.Statement), c.PayloadType, c.KeyID, c.Signature, keys, correctionType)
}

// VerifyCorrections checks a page of GET /v1/rwa/corrections with at least one record.
func VerifyCorrections(data []byte, keys []Key) ([]Correction, error) {
	var page struct {
		Embedded struct{ Records []Correction } `json:"_embedded"`
	}
	if err := json.Unmarshal(data, &page); err != nil || page.Embedded.Records == nil {
		return nil, errors.New("not_a_corrections_file")
	}
	if len(page.Embedded.Records) == 0 {
		return nil, errors.New("nothing_to_check")
	}
	for _, c := range page.Embedded.Records {
		if err := VerifyCorrection(c, keys); err != nil {
			return nil, err
		}
	}
	return page.Embedded.Records, nil
}

func run(args []string) error {
	corrections := len(args) > 0 && args[0] == "--corrections"
	most := 3
	if corrections {
		args, most = args[1:], 2
	}
	if len(args) < 2 || len(args) > most || slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "--") }) {
		return errors.New("usage: go run . keys.json report.json [report.csv] | --corrections keys.json corrections.json")
	}
	files := make([][]byte, len(args))
	for i, name := range args {
		var err error
		if files[i], err = os.ReadFile(name); err != nil {
			return err
		}
	}
	var methods struct{ Keys []Key }
	if err := json.Unmarshal(files[0], &methods); err != nil {
		return err
	}
	if corrections {
		checked, err := VerifyCorrections(files[1], methods.Keys)
		if err != nil {
			return err
		}
		for _, c := range checked {
			var s struct{ Reason string }
			if err := json.Unmarshal([]byte(c.Statement), &s); err != nil {
				return err
			}
			fmt.Printf("valid correction: %s\n", s.Reason)
		}
		fmt.Printf("%d corrections checked\n", len(checked))
		return nil
	}
	var csv []byte
	if len(files) > 2 {
		csv = files[2]
	}
	r, err := VerifyReport(files[1], methods.Keys, csv)
	if err != nil {
		return err
	}
	fmt.Printf("valid report: %s, ledger %d, %d rows, data version %d\n", r.Asset.ID, r.Ledger, r.Rows, r.DataVersion)
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "not valid:", err)
		os.Exit(1)
	}
}
