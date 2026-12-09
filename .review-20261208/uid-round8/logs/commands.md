# fix-round8 — commands run (sanitized)

No secrets, no VM/SSH/network/socket/BPF/Hydra/capture/mount/namespace operation.
All commands were local, on the development host as uid 1000 (never root).

## Read the run-6 evidence (source of the defect)

```
cat /tmp/opencode/team2-identity-run6-20261208-w66ibh6u/report.md
cat /tmp/opencode/team2-identity-run6-20261208-w66ibh6u/gate-table.tsv
cat /tmp/opencode/team2-identity-run6-20261208-w66ibh6u/logs/discriminator-setpriv-vs-setuid.log
cat /tmp/opencode/team2-identity-run6-20261208-w66ibh6u/logs/preflight-attempt2-bounded-scope.log
cat /tmp/opencode/team2-identity-run6-20261208-w66ibh6u/evidence/preflight-bounded-scope-identity/exec-stage.json
```

## Confirm the kernel semantics cited by the fix (local man pages)

```
man 7 capabilities        # P'(permitted)/P'(effective); SECBIT_KEEP_CAPS;
                          # "Effect of user ID changes on capabilities"
man 1 setpriv             # PR_SET_KEEPCAPS ordering; --bounding-set/--inh-caps/
                          # --ambient-caps semantics
cat /proc/sys/kernel/cap_last_cap
setpriv --version
python3 -V
```

## RED: run the round-8 tests against the round-7 reviewed sources

```
cd /tmp/opencode/guard-identity-harness-20261205/fix-round8/red/newtests-vs-old
python3 ../red_exec_tests.py . .     # 5 of 5 exec-stage tests RED
python3 ../red_old_argv_leak.py .    # 9 defect assertions (0700 exec as 61003)
```

## GREEN: the round-8 sources

```
cd /home/Technik12345/vscodeprojects/ad-hydra
python3 tests/operator/guard-identity/test_uid.py      # 382 checks, 0 failed
bash   tests/operator/guard-identity/test_shell.sh     # all shell checks passed (348 ok)
bash -n tests/operator/guard-identity/*.sh
python3 -m py_compile tests/operator/guard-identity/*.py
bash   tests/operator/guard-identity/driver.sh --dry-run   # refuses politely; creates nothing
```

## Package assembly

```
mkdir -p fix-round8/{pre,post,red,logs,diffs}
cp -a fix-round7/post/. fix-round8/pre/          # round-7 baseline preserved
for f in README.md driver.sh ...; do cp tests/operator/guard-identity/$f fix-round8/post/; done
diff -u pre/<f> post/<f> > diffs/<f>.diff ; diff -u /dev/null post/uid_exec.py >> prepost.diff
sha256sum over post/   > newfile-manifest.txt
sha256sum over pre/    > prefile-manifest.txt
sha256sum over package > manifest.json
du -sh .               # 4.0M before cleanup, 3.4M after removing only my own __pycache__
```

## Cleanup

```
find fix-round8 -name __pycache__ -type d -prune -exec rm -rf {} +
```

Nothing else was removed. `fix-round7/` is byte-identical, `team2-identity-run6-*`
is untouched, `/var/tmp/hydra-pinned-20261208` was never accessed.
