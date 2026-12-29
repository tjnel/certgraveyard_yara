import "pe"

rule MAL_Compromised_Cert_FakeDocument_GlobalSign_7E1CE7242C57E57F4093E8D0 {
   meta:
      description         = "Detects FakeDocument with compromised cert (GlobalSign)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-08-10"
      version             = "1.0"

      hash                = "136cfcb60ae24cf26b9d9343ea0083ce4d9e550095bde35e3e76d484aed65fef"
      malware             = "FakeDocument"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "BLUE BAY SOFTWARE DEVELOPERS LLC"
      cert_issuer_short   = "GlobalSign"
      cert_issuer         = "GlobalSign GCC R45 EV CodeSigning CA 2020"
      cert_serial         = "7e:1c:e7:24:2c:57:e5:7f:40:93:e8:d0"
      cert_thumbprint     = "541500951212ed1e70bb007c743ff6fd3ea4d3de"
      cert_valid_from     = "2026-08-10"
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
         sig.serial == "7e:1c:e7:24:2c:57:e5:7f:40:93:e8:d0"
      )
}
