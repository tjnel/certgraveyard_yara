import "pe"

rule MAL_Compromised_Cert_GhostPulse_SSL_com_18A12E18CE140DB8397C579297C01BE0 {
   meta:
      description         = "Detects GhostPulse with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-23"
      version             = "1.0"

      hash                = "b6f5b8800ffa82385a0b010e189b9e96e974b9fbb43d647496a7f67a832ae7dd"
      malware             = "GhostPulse"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Myiesha Parish"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "18:a1:2e:18:ce:14:0d:b8:39:7c:57:92:97:c0:1b:e0"
      cert_thumbprint     = "b57a61f4d6043ce67b50a05ff204bcdd89867c82"
      cert_valid_from     = "2026-10-23"
      cert_valid_to       = "2027-10-23"

      country             = "US"
      state               = "Texas"
      locality            = "Spring"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "18:a1:2e:18:ce:14:0d:b8:39:7c:57:92:97:c0:1b:e0"
      )
}
