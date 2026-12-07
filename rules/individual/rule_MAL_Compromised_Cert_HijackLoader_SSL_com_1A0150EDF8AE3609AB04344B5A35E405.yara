import "pe"

rule MAL_Compromised_Cert_HijackLoader_SSL_com_1A0150EDF8AE3609AB04344B5A35E405 {
   meta:
      description         = "Detects HijackLoader with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-10"
      version             = "1.0"

      hash                = "16cb434af2466032856d60c27d483fc24a83c8bb3e2f5cdb0ff728cef56cc7b7"
      malware             = "HijackLoader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Deazuah Sudler"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "1a:01:50:ed:f8:ae:36:09:ab:04:34:4b:5a:35:e4:05"
      cert_thumbprint     = "4457ceba3f5bc14e3b81e609a4df32e8d56fdd4a"
      cert_valid_from     = "2026-11-10"
      cert_valid_to       = "2027-11-10"

      country             = "US"
      state               = "Florida"
      locality            = "Jacksonville"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "1a:01:50:ed:f8:ae:36:09:ab:04:34:4b:5a:35:e4:05"
      )
}
