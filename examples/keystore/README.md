# Disposable keystore walkthrough

Use CertView's **Tools | CertView | Generate Self-Signed Certificate** action to
create a throwaway `localhost.p12` and certificate in this directory. Choose
`localhost` as the DNS name and a password used only for this example.

Then try the main keystore flows:

1. Open `localhost.p12` and inspect its certificate chain and algorithms.
2. Choose whether to remember the example password in the IDE Password Safe.
3. Open **Tools | CertView | Create or Manage Keystore**, import the generated
   certificate, and save a JKS copy.
4. Use **Convert to PEM** on the generated store and confirm that CertView
   writes a sibling file without overwriting an existing one.
5. Delete the generated `.p12`, `.jks`, `.pem`, and `.bak` files when done.

Generated stores and private keys are intentionally ignored by Git. Never use
a production password, private key, or customer certificate in an example.
