import "pe"

rule MAL_Compromised_Cert_FakeWallet_SSL_com_607FD73B65B20C954E6833EEC6038C8A {
   meta:
      description         = "Detects FakeWallet with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-08-19"
      version             = "1.0"

      hash                = "ddeac8310dbb2d51b73f60c099d5c8106102abc0a9d8a446f297ded8d1502e24"
      malware             = "FakeWallet"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Shaquantae Goodnight"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "60:7f:d7:3b:65:b2:0c:95:4e:68:33:ee:c6:03:8c:8a"
      cert_thumbprint     = "91A787C6E914DDB11170E179D1F5D52BE2B59018"
      cert_valid_from     = "2026-08-19"
      cert_valid_to       = "2027-08-19"

      country             = "US"
      state               = "Virginia"
      locality            = "Henrico County"
      email               = "???"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "60:7f:d7:3b:65:b2:0c:95:4e:68:33:ee:c6:03:8c:8a"
      )
}
