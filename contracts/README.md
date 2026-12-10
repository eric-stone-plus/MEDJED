# Contracts

The three JSON documents that cross the kernel boundary:

| File | Go source of truth | Who writes it |
|---|---|---|
| `action.json` | `kernel/internal/action/action.go` | the host session, `medjed recon`, `medjed spend` |
| `decision.json` | `kernel/internal/decision/decision.go` | the kernel |
| `record.json` | `kernel/internal/ledger/ledger.go` | the kernel |

The Go structs are authoritative. These schemas are the reviewable copy that a
non-Go caller can validate against; a change to a field name or a required
field must land in both places in the same change.

Two properties are intentional and must survive any edit:

- `action.json` has no free-form command-line field. `params` is a typed map
  whose keys are declared by the instrument manifest; the kernel renders argv
  itself.
- `target.path` is separate from `target.host`. A path cannot change the host
  the scope checker judged, and `urlFor` appends it only after the check.

A Go test in `kernel/internal/contracts` marshals a sample of each struct and
checks that the schema's required keys are present. The test does not implement
a full JSON Schema validator; it catches drift in the fields that matter.
