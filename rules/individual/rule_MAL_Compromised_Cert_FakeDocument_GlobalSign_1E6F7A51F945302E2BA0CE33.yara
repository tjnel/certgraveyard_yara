import "pe"

rule MAL_Compromised_Cert_FakeDocument_GlobalSign_1E6F7A51F945302E2BA0CE33 {
   meta:
      description         = "Detects FakeDocument with compromised cert (GlobalSign)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-07-23"
      version             = "1.0"

      hash                = "0c62599752a42ad46c80d7064cddcf35becf89ca72651b903f350b863898aab2"
      malware             = "FakeDocument"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "BLUE BAY SOFTWARE DEVELOPERS LLC"
      cert_issuer_short   = "GlobalSign"
      cert_issuer         = "GlobalSign GCC R45 EV CodeSigning CA 2020"
      cert_serial         = "1e:6f:7a:51:f9:45:30:2e:2b:a0:ce:33"
      cert_thumbprint     = "058e04e6014aaef2dbd44f89bba026cc266e57f5"
      cert_valid_from     = "2026-07-23"
      cert_valid_to       = "2027-04-04"

      country             = "US"
      state               = "Florida"
      locality            = "Miami"
      email               = "info@bluebaysoftware.dev"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "GlobalSign GCC R45 EV CodeSigning CA 2020" and
         sig.serial == "1e:6f:7a:51:f9:45:30:2e:2b:a0:ce:33"
      )
}
