import "pe"

rule MAL_Compromised_Cert_ReggerTaskBot_Certum_528367D6258DB1270100AC2393A699E4 {
   meta:
      description         = "Detects ReggerTaskBot with compromised cert (Certum)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-30"
      version             = "1.0"

      hash                = "688a5bcb6b37e772f3c424334cfa8f31f763cf02339d2bcd12800b9ab2a6565d"
      malware             = "ReggerTaskBot"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Goto 10 Software Oy"
      cert_issuer_short   = "Certum"
      cert_issuer         = "Certum Code Signing 2021 CA"
      cert_serial         = "52:83:67:d6:25:8d:b1:27:01:00:ac:23:93:a6:99:e4"
      cert_thumbprint     = "2530BB7FDB2A976135372567A868480C2C9323AB"
      cert_valid_from     = "2026-10-30"
      cert_valid_to       = "2027-10-30"

      country             = "FI"
      state               = "Uusimaa"
      locality            = "Sipoo"
      email               = "???"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Certum Code Signing 2021 CA" and
         sig.serial == "52:83:67:d6:25:8d:b1:27:01:00:ac:23:93:a6:99:e4"
      )
}
