# Specification

Language-neutral description of what every implementation must do, written from the C++
reference and checked against its output:

- `transactions/` one file per transaction type: fields, byte layout, an example; `index.json`
  lists them with the encoding vocabulary; `README.md` explains the schema
- `signing.md` keys, the transaction envelope, the chain-bound digest (`ZBC-TX`), sealed messages (`ZBE1`), message
  signing (`ZBC-MSG-v2`), proof of ownership and the other in-body signatures
- `commands.md` the commands a table row cannot describe: files, what a node is asked, the exact words of refusals
- `helpers.json` the commands that send no transaction
- `addresses.md` account types, the `ZBC_`/`ZBQ_`/`ZNK_`/`ZBS_` text form, what a recipient may be and what is no account
- `node-keys.md` the typed node keys: key hash, the node's own account, proof of ownership and
  bodies, and how a caller chooses between them and bare node keys
- `api.md` the node HTTP calls the tools use, the submit payload, replies and error classes,
  and how a gateway differs from a node
- `untrusted-data.md` **read this before you display anything.** Every string on the chain was
  chosen by a stranger. What the protocol constrains, what it does not, and the safe way to show a
  token icon
- `cli-contract.md` exit codes, options, environment variables, JSON output shape
- `vectors/` test vectors produced by running the C++ tools (`../scripts/make-vectors.py`),
  and `node-keys.json`, which `../scripts/make-node-key-vectors.py` computes.
  Every implementation runs all of them in CI; `../scripts/check-spec-formulas.py` checks
  that the documents' formulas reproduce them
