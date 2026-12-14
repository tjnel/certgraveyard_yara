import "pe"

rule MAL_Compromised_Cert_Golden_Gh0st_Loader_DigiCert_4E9391E83D3663613DD0192261CB30F {
   meta:
      description         = "Detects Golden Gh0st Loader with compromised cert (DigiCert)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-07-08"
      version             = "1.0"

      hash                = "d5d4c8ffd3f33f498e365f7f7bc1c8da02f2095010a2894fb886ce81309d4dde"
      malware             = "Golden Gh0st Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "PARSEK INKREMENT DOO Nis"
      cert_issuer_short   = "DigiCert"
      cert_issuer         = "DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1"
      cert_serial         = "4e:93:91:e8:3d:36:63:61:3d:d0:19:22:61:cb:30:f"
      cert_thumbprint     = "24ce72f7521522b7e5937bf965c04958216740ff"
      cert_valid_from     = "2026-07-08"
      cert_valid_to       = "2027-07-07"

      country             = "RS"
      state               = "---"
      locality            = "Nis"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1" and
         sig.serial == "4e:93:91:e8:3d:36:63:61:3d:d0:19:22:61:cb:30:f"
      )
}
