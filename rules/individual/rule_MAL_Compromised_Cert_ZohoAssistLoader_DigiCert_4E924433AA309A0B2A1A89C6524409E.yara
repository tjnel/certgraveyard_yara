import "pe"

rule MAL_Compromised_Cert_ZohoAssistLoader_DigiCert_4E924433AA309A0B2A1A89C6524409E {
   meta:
      description         = "Detects ZohoAssistLoader with compromised cert (DigiCert)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-04-23"
      version             = "1.0"

      hash                = "3112301233e54aef10afb7c08c019c55037ba19b00bd10724811b91e25b1b875"
      malware             = "ZohoAssistLoader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "ROYAL EXPRESS, LLC"
      cert_issuer_short   = "DigiCert"
      cert_issuer         = "DigiCert Trusted G4 Code Signing RSA4096 SHA256 2021 CA1"
      cert_serial         = "4e:92:44:33:aa:30:9a:0b:2a:1a:89:c6:52:44:09:e"
      cert_thumbprint     = "f03457de0e2331b300fd66f099551a561dcbe571"
      cert_valid_from     = "2026-04-23"
      cert_valid_to       = "2027-04-22"

      country             = "US"
      state               = "MICHIGAN"
      locality            = "Lansing"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "DigiCert Trusted G4 Code Signing RSA4096 SHA256 2021 CA1" and
         sig.serial == "4e:92:44:33:aa:30:9a:0b:2a:1a:89:c6:52:44:09:e"
      )
}
