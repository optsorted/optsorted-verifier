# Security policy

Please report a security issue privately by email to **security@optsorted.com**. Do not open a
public issue or pull request for it.

Include what you found, how to reproduce it (a sample file helps), and the version you used
(`npm ls @optsorted/verifier`, or the commit). We will acknowledge your report and agree a
disclosure date with you.

In scope: anything that makes the verifier report OK for a file that was altered or not signed
by the published keys, report BROKEN for a genuine file, crash or exhaust memory on a crafted
file in a way the documented limits do not cover, or print misleading output. Issues in the
OptSorted service itself are welcome at the same address.

Only the latest release gets fixes.
