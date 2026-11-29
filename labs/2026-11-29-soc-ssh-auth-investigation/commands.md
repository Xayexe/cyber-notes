# Linux Command Notes: SOC Lab 01

These are the Linux commands I used and what I learned from them. I kept a command reference open while working through the lab so I could understand the syntax and interpret each result.

## Launch Ubuntu from PowerShell

```powershell
wsl -d Ubuntu
```

- `wsl`: Windows Subsystem for Linux
- `-d`: Choose a distribution
- `Ubuntu`: The installed Linux distribution

## Navigate and create folders

```bash
pwd
mkdir -p ~/soc-labs/ssh-investigation
cd ~/soc-labs/ssh-investigation
```

- `pwd`: Print the current working directory
- `mkdir`: Create a directory
- `-p`: Create missing parent directories; do not fail if the directory already exists
- `~`: My home directory
- `cd`: Change the current directory

## Inspect the file

```bash
ls -lh auth.log
wc -l auth.log
cat auth.log
```

- `ls -lh`: List file details with human-readable sizes
- `wc -l`: Count newline characters, corresponding to the 14 log entries in this file
- `cat`: Print the file content

## Search for authentication events

```bash
grep "Failed password" auth.log
grep -c "Failed password" auth.log
grep "Accepted" auth.log
grep -n "Accepted" auth.log
```

- `grep`: Search lines for matching text
- `-c`: Count matching lines
- `-n`: Show the line number alongside each match
- `"Failed password"`: Text pattern used to identify authentication failures
- `"Accepted"`: Text pattern used to identify successful authentications

I used these commands to identify **9 failed** and **5 accepted** events.

## Extract IP addresses and count activity

```bash
awk '{for(i=1;i<=NF;i++) if($i=="from") print $(i+1)}' auth.log
awk '{for(i=1;i<=NF;i++) if($i=="from") print $(i+1)}' auth.log | sort | uniq -c
awk '{for(i=1;i<=NF;i++) if($i=="from") print $(i+1)}' auth.log | sort | uniq -c | sort -nr
```

- `awk`: Process a line as fields separated by whitespace
- `NF`: Number of fields in the current line
- `$i=="from"`: Find the field containing the word `from`
- `$(i+1)`: Print the field immediately after `from`, which is the source IP in this simulated log
- `|`: Pass one command's standard output to the next command
- `sort`: Arrange identical lines next to each other
- `uniq -c`: Count consecutive identical lines
- `sort -nr`: Sort the counts numerically, highest first

I learned why `sort` matters before `uniq -c`: `uniq` counts adjacent duplicates, not every duplicate scattered through the file.

The `awk` extraction uses the `from` field rather than a fixed field number because failed logins for invalid users contain extra words.

## Copy and hash the evidence

```bash
cp auth.log auth-evidence.log
sha256sum auth.log auth-evidence.log
```

- `cp`: Copy the original log to a second file
- `sha256sum`: Compute a SHA-256 hash of each file's contents
- Matching hashes indicate matching contents at the moment of comparison

## Important investigation lesson

I should not rely only on the number of times an IP address appears. I also need to examine timestamps, account names, login results, and any actions taken after access was granted. A successful login is an observation; an unauthorized login or compromised account is a conclusion that needs additional evidence.

**Scope:** Commands operated on locally created simulated evidence only.
