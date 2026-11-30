import "pe"

rule MAL_Compromised_Cert_FakeRVTools_SSL_com_408E288A5BDFCD3015F4FA57582A8868 {
   meta:
      description         = "Detects FakeRVTools with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-11"
      version             = "1.0"

      hash                = "69c97192341aca1e9248e014455554372d9fee484b142b860cd81a99a1a7af4c"
      malware             = "FakeRVTools"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Christopher Crow"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "40:8e:28:8a:5b:df:cd:30:15:f4:fa:57:58:2a:88:68"
      cert_thumbprint     = "66b992c80dc845fe652bb6eb98cca861578a9e64"
      cert_valid_from     = "2026-11-11"
      cert_valid_to       = "2027-11-11"

      country             = "US"
      state               = "Illinois"
      locality            = "La Salle"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "40:8e:28:8a:5b:df:cd:30:15:f4:fa:57:58:2a:88:68"
      )
}
