# jhn-plan-ver-2

Password-protected, encrypted static copy of the JHN Plan.

The public repository contains only the login page, its code, and `plan.enc.json`. The readable Plan and the password stay in the local, Git-ignored `private/` directory.

## Update the Plan

1. Edit `private/plan.html` locally.
2. Run `node tools/encrypt-plan.mjs`.
3. Check `git status --short` and confirm `private/` is absent.
4. Commit and push the changed `plan.enc.json`.

The password is read from `private/password.txt`, which must be a UTF-8 file with one line and file permissions `0600`. Keep a copy of that password in a password manager. To rotate it, replace the local password file, encrypt again, and deploy the new ciphertext.

This is client-side encryption, not account-based access control. Anyone who knows the shared password can read and save the Plan. GitHub Pages and the repository remain public, but they only receive ciphertext. Password guesses can be made offline, so keep a long, randomly generated password.
