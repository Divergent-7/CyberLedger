# Lab recordings

`CyberLedger-data-backup.zip` holds the data behind the anomaly model (#49, #51). The app doesn't read it.

- **`lab*-train.csv`, `lab*-test.csv`:** the tables from `lab export`, one row per address snapshot.
- **`lab*-train-noprobe.csv`:** the train tables without the SSH line that the attack runner added before #137. The live model was trained on these two.
- **`notes-*.csv`:** which address ran which session, and when.
- **`models-one/`:** the live model.
- **`experiments/final/`:** the final test on Lab 2. The app caught 40 of 40 attacks, with 2 false alarms in 32 normal sessions.

Both test recordings have been used. A changed model or rule needs a new recording for a fair test. The raw logs are not in the zip.
