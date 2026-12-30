import "pe"

rule MAL_Compromised_Cert_Nullezz_Stealer_DigiCert_D12417B6AAD5148ACAAA5B4FC428EF1 {
   meta:
      description         = "Detects Nullezz Stealer with compromised cert (DigiCert)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-04-11"
      version             = "1.0"

      hash                = "d52e5d6c4d6033089629a78b163087fd4ed888c4454018bbf69192507d3c4825"
      malware             = "Nullezz Stealer"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Starcomm Wireless, Inc."
      cert_issuer_short   = "DigiCert"
      cert_issuer         = "DigiCert Trusted G4 Code Signing RSA4096 SHA256 2021 CA1"
      cert_serial         = "d1:24:17:b6:aa:d5:14:8a:ca:aa:5b:4f:c4:28:ef:1"
      cert_thumbprint     = "2a736d1c57ce9454811918f5e529c68091115242"
      cert_valid_from     = "2026-04-11"
      cert_valid_to       = "2027-04-13"

      country             = "US"
      state               = "Hawaii"
      locality            = "Honolulu"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "DigiCert Trusted G4 Code Signing RSA4096 SHA256 2021 CA1" and
         sig.serial == "d1:24:17:b6:aa:d5:14:8a:ca:aa:5b:4f:c4:28:ef:1"
      )
}
