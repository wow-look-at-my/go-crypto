#!/bin/sh
# Makes the files of this directory: make.sh SSH-KEYGEN SK-DUMMY. ssh-keygen is of the development source of OpenSSH
# after 10.6p2, and SK-DUMMY is the sk-dummy.so that its tests build. The files webauthn.* are of its tests.
set -eu
keygen=$1
export SSH_SK_PROVIDER="$2"
cd "$(dirname "$0")"

rm -f ca* ecdsa* mldsa* by_* message
printf 'the signed data\n' >message
"$keygen" -q -t ed25519 -N '' -C ca -f ca
for type in mldsa44-ed25519 mldsa87-p384 ecdsa384-sk ecdsa-sk; do
	name=$(echo "$type" | tr - _)
	"$keygen" -q -t "$type" -N '' -C "$type" -f "$name"
	"$keygen" -q -s ca -I "$type" -n me -V always:forever "$name.pub"
	"$keygen" -q -Y sign -n test -f "$name" <message >"$name.sig"
	"$keygen" -l -f "$name.pub" >"$name.fingerprint"
	"$keygen" -l -v -f "$name.pub" | sed 1d >"$name.picture"
	case $type in
	mldsa*) "$keygen" -r host -f "$name.pub" >"$name.sshfp" ;;
	esac
done
cp mldsa87_p384 mldsa87_p384_locked
"$keygen" -q -p -P '' -N passphrase -f mldsa87_p384_locked
# A certificate that a new kind of key signed.
cp mldsa44_ed25519.pub by_mldsa87.pub
"$keygen" -q -s mldsa87_p384 -I by -n me -V always:forever by_mldsa87.pub
rm by_mldsa87.pub
