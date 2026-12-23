import "pe"

rule MAL_Compromised_Cert_FakeTrading_SSL_com_1A599A1F3A1AEE2C5B057DACCC1BD722 {
   meta:
      description         = "Detects FakeTrading with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-12"
      version             = "1.0"

      hash                = "e81f332b5b3694176dae355038bba9cf07e987e4c765a39146f4ec68224d405d"
      malware             = "FakeTrading"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Marki Wyat"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "1a:59:9a:1f:3a:1a:ee:2c:5b:05:7d:ac:cc:1b:d7:22"
      cert_thumbprint     = "caaf9078c73f25d20a2169bf182aaf5c1446a93a"
      cert_valid_from     = "2026-12-12"
      cert_valid_to       = "2027-12-12"

      country             = "US"
      state               = "Virginia"
      locality            = "Scott County"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "1a:59:9a:1f:3a:1a:ee:2c:5b:05:7d:ac:cc:1b:d7:22"
      )
}
