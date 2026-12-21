### Fixed (audit events no longer slow down as the log grows)

- With `PHANTOM_AUDIT=1`, each event read the whole audit log twice to find the previous signature and sequence number. It now reads only the tail of the log, with the same chain and sequence results.
