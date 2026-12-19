import "pe"

rule MAL_Compromised_Cert_Forever_Botnet_BR_01_SSL_com_100504EA23D6A8B7E7EC91CBEF744E4A {
   meta:
      description         = "Detects Forever Botnet,BR-01 with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-03"
      version             = "1.0"

      hash                = "797a248cc79173b9e90d05032875f8b2402f12448e7ef3f70e5d6c7a650b37d8"
      malware             = "Forever Botnet,BR-01"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Jose Garcia"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "10:05:04:ea:23:d6:a8:b7:e7:ec:91:cb:ef:74:4e:4a"
      cert_thumbprint     = "83f5c5f4c0c70ed4d9f4944c1acfba1839468672"
      cert_valid_from     = "2026-12-03"
      cert_valid_to       = "2027-12-03"

      country             = "US"
      state               = "Texas"
      locality            = "Houston"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "10:05:04:ea:23:d6:a8:b7:e7:ec:91:cb:ef:74:4e:4a"
      )
}
