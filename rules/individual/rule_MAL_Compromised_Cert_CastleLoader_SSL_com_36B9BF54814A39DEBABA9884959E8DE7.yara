import "pe"

rule MAL_Compromised_Cert_CastleLoader_SSL_com_36B9BF54814A39DEBABA9884959E8DE7 {
   meta:
      description         = "Detects CastleLoader with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-01"
      version             = "1.0"

      hash                = "842358c0526860b76c63870c5ece853895925fd4f9a990e04d732ffcf609efa2"
      malware             = "CastleLoader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Tory Duncan"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "36:b9:bf:54:81:4a:39:de:ba:ba:98:84:95:9e:8d:e7"
      cert_thumbprint     = "4aac707c35e3a96df6fbc22a4d765144a4cafcaf"
      cert_valid_from     = "2026-12-01"
      cert_valid_to       = "2027-12-01"

      country             = "US"
      state               = "Louisiana"
      locality            = "Thibodaux"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "36:b9:bf:54:81:4a:39:de:ba:ba:98:84:95:9e:8d:e7"
      )
}
