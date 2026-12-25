# Go Cryptography

[![Go Reference](https://pkg.go.dev/badge/golang.org/x/crypto.svg)](https://pkg.go.dev/golang.org/x/crypto)

This repository holds supplementary Go cryptography packages.

## This Fork

The module keeps the name `golang.org/x/crypto`. A program uses the fork with a `replace` line in its go.mod. The changes are all in `ssh`, which does what the client of OpenSSH does:

- every cipher, MAC and key exchange of OpenSSH, for clients and servers
- the compressions `zlib@openssh.com` and `zlib` (`Config.Compressions`)
- new keys after a time (`Config.RekeyInterval`)
- host-based sign-in, a change of the password, host-bound signatures and the GSSAPI key exchanges (`HostbasedCallback` and the fields of `ClientConfig`)
- idle limits for channels (`Client.SetChannelTimeouts`), and `Client.Ping`
- the key types `ssh-mldsa87-p384` and `sk-ecdsa-sha2-nistp384@openssh.com`, and the signatures that a web browser makes with a security key
- agent forwarding by the names of RFC 9987
- patience with old and unusual servers (`Config.OpenSSHCompat`)

The defaults are those of upstream. Run the tests with `go test ./...`, as a user other than root and with OpenSSH installed. Do not run `go-toolchain` here: it rewrites the files of upstream.

## Report Issues / Send Patches

This repository uses Gerrit for code changes. To learn how to submit changes to
this repository, see https://go.dev/doc/contribute.

The git repository is https://go.googlesource.com/crypto.

The main issue tracker for the crypto repository is located at
https://go.dev/issues. Prefix your issue with "x/crypto:" in the
subject line, so it is easy to find.

Note that contributions to the cryptography package receive additional scrutiny
due to their sensitive nature. Patches may take longer than normal to receive
feedback.
