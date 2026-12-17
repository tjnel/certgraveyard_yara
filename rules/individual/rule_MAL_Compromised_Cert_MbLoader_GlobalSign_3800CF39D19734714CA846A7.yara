import "pe"

rule MAL_Compromised_Cert_MbLoader_GlobalSign_3800CF39D19734714CA846A7 {
   meta:
      description         = "Detects MbLoader with compromised cert (GlobalSign)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2025-10-14"
      version             = "1.0"

      hash                = "6248ff696b6c1264dfd58aa2d12769e1947c99bc28b2381b554390d288507e8e"
      malware             = "MbLoader"
      malware_type        = "Unknown"
      malware_notes       = "https://rogueauthority.org/mailbird-4-38-2-supply-chain-signed-dll"

      signer              = "Health Super One Inc."
      cert_issuer_short   = "GlobalSign"
      cert_issuer         = "GlobalSign GCC R45 EV CodeSigning CA 2020"
      cert_serial         = "38:00:cf:39:d1:97:34:71:4c:a8:46:a7"
      cert_thumbprint     = "5dae4d578ee83e298b1fa5659efaca35d0d2c567"
      cert_valid_from     = "2025-10-14"
      cert_valid_to       = "2028-10-14"

      country             = "US"
      state               = "New York"
      locality            = "Elmhurst"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "GlobalSign GCC R45 EV CodeSigning CA 2020" and
         sig.serial == "38:00:cf:39:d1:97:34:71:4c:a8:46:a7"
      )
}
