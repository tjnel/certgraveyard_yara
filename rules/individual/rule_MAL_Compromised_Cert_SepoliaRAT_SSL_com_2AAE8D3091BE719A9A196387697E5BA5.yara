import "pe"

rule MAL_Compromised_Cert_SepoliaRAT_SSL_com_2AAE8D3091BE719A9A196387697E5BA5 {
   meta:
      description         = "Detects SepoliaRAT with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-12"
      version             = "1.0"

      hash                = "09e4d4036597d7ee92289645814424b01a0098270c0e39dd1f95f1c8675b8759"
      malware             = "SepoliaRAT"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Christina Potter"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "2a:ae:8d:30:91:be:71:9a:9a:19:63:87:69:7e:5b:a5"
      cert_thumbprint     = "d4cd7d2b2a2dd4adc0aa7f95a85d7f1277af64b8"
      cert_valid_from     = "2026-11-12"
      cert_valid_to       = "2027-11-12"

      country             = "US"
      state               = "Michigan"
      locality            = "Greenville"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "2a:ae:8d:30:91:be:71:9a:9a:19:63:87:69:7e:5b:a5"
      )
}
