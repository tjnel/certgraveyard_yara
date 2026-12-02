import "pe"

rule MAL_Compromised_Cert_Unknown_GlobalSign_46CA7B7A979DDC7762406C9F {
   meta:
      description         = "Detects Unknown with compromised cert (GlobalSign)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2025-03-21"
      version             = "1.0"

      hash                = "a4d3953061a1cebfb5f6de44aae3066d9f4b93c08497fd6f6d32d5150cb4aac4"
      malware             = "Unknown"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "NeuroCheck GmbH"
      cert_issuer_short   = "GlobalSign"
      cert_issuer         = "GlobalSign GCC R45 EV CodeSigning CA 2020"
      cert_serial         = "46:ca:7b:7a:97:9d:dc:77:62:40:6c:9f"
      cert_thumbprint     = "c8747b8aa19dbb3e8bd2c4aeae4218d2a01647e4"
      cert_valid_from     = "2025-03-21"
      cert_valid_to       = "2028-03-21"

      country             = "DE"
      state               = "Baden-Wuerttemberg"
      locality            = "Remseck am Neckar"
      email               = "info@neurocheck.com"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "GlobalSign GCC R45 EV CodeSigning CA 2020" and
         sig.serial == "46:ca:7b:7a:97:9d:dc:77:62:40:6c:9f"
      )
}
