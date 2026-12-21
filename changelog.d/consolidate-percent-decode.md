### Changed (one URL percent-decoder)

- The proxy route guard, the dotenv secret heuristics and the OAuth loopback listener now share one percent-decoder, `phantom_core::percent`, in place of three copies. Behavior is unchanged.
