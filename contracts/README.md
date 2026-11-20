# Withdrawal-right contract audit candidates

These contracts are implementation candidates, not production deployments.
They encode two controls: the asset token does not activate until both the
registrar and custodian have acted, and default transfer from escrow requires
matching instructions from separate servicer and trustee roles.

The candidates also reject same-address registrar/custodian and
servicer/trustee actions, clear stale redemption authorization on transfer,
bind pledge terms to chain/contract/loan context, prevent loan-ID reuse, require
trustee-authorized repayment release, and reject unsolicited safe transfers
that could otherwise strand an entitlement in escrow. These controls have been
reviewed in source and are not a substitute for compilation, invariant testing,
formal review, or an independent audit.

They must not be deployed with live assets or capital until all of the following
are complete:

- lane-specific counsel confirms that the token maps to an enforceable
  withdrawal entitlement and is not being represented as title;
- Foundry-based unit, invariant, fuzz and fork tests are added;
- Slither/static analysis and an independent smart-contract audit have no open
  critical or high findings;
- role administration is moved to reviewed multisigs with delay and recovery;
- the custodian completes a testnet acknowledgement, repayment release, default
  transfer and physical-delivery rehearsal;
- deployed bytecode, compiler settings and source are reproducibly verified.
