package policy

import "github.com/zerorayhq/zeroray/internal/contracts"

// Person is what the self-decision rule of ADR-0069 decision 5 compares
// for one users record (WS2's users table, contract #137).
type Person = contracts.PersonIdentity

// PersonReader reads the person identity of users records (WS2's reader;
// ErrNotFound and absent entries for unknown IDs and for break-glass).
type PersonReader = contracts.UserReader

// samePerson is the self-decision rule of ADR-0069 decision 5.
func samePerson(a, b Person) bool { return contracts.SamePerson(a, b) }
