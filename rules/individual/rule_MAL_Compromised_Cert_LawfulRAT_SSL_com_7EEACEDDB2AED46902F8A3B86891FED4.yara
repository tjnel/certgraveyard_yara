import "pe"

rule MAL_Compromised_Cert_LawfulRAT_SSL_com_7EEACEDDB2AED46902F8A3B86891FED4 {
   meta:
      description         = "Detects LawfulRAT with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-07"
      version             = "1.0"

      hash                = "590ab01503759a6e23f924d0812bb5e16e927561ba628f2761b6d55f72eee7c5"
      malware             = "LawfulRAT"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Asia Heard"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "7e:ea:ce:dd:b2:ae:d4:69:02:f8:a3:b8:68:91:fe:d4"
      cert_thumbprint     = "6d4c2cf44a87ef27aaaa0b66f013ffef14cfb4c0"
      cert_valid_from     = "2026-11-07"
      cert_valid_to       = "2027-11-07"

      country             = "US"
      state               = "Alabama"
      locality            = "Tallassee"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "7e:ea:ce:dd:b2:ae:d4:69:02:f8:a3:b8:68:91:fe:d4"
      )
}
