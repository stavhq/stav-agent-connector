// Package captures holds passkey answers made by a real browser with a virtual authenticator, one
// for each algorithm. The vectors are made from them, so the checks are tested against a browser
// and not against our own signer.
package captures

import _ "embed"

//go:embed passkeys.json
var Passkeys []byte
