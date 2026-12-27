import "pe"

rule MAL_Compromised_Cert_FakeRMM_SSL_com_547EF6CE687C02A90D0CB007B47BC642 {
   meta:
      description         = "Detects FakeRMM with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-20"
      version             = "1.0"

      hash                = "ce2248a19f4b2eb3094d76837319f59d909e633baa2c09e02cb5bb7e36bd5601"
      malware             = "FakeRMM"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "LAST OG TANK AS"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "54:7e:f6:ce:68:7c:02:a9:0d:0c:b0:07:b4:7b:c6:42"
      cert_thumbprint     = "7ec5f4c2d12af7de05f4402cce23af4b800b9e23"
      cert_valid_from     = "2026-11-20"
      cert_valid_to       = "2027-11-20"

      country             = "NO"
      state               = "Akershus"
      locality            = "Rud"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "54:7e:f6:ce:68:7c:02:a9:0d:0c:b0:07:b4:7b:c6:42"
      )
}
