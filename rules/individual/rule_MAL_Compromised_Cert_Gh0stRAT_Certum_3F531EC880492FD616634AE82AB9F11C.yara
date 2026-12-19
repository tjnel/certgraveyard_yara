import "pe"

rule MAL_Compromised_Cert_Gh0stRAT_Certum_3F531EC880492FD616634AE82AB9F11C {
   meta:
      description         = "Detects Gh0stRAT with compromised cert (Certum)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-13"
      version             = "1.0"

      hash                = "d5b9331e6c35b3c92b1d7c244790e4f77f517002183eb03f477ddd6f81054a40"
      malware             = "Gh0stRAT"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "铜陵挽枫网络科技有限公司"
      cert_issuer_short   = "Certum"
      cert_issuer         = "Certum Extended Validation Code Signing 2021 CA"
      cert_serial         = "3f:53:1e:c8:80:49:2f:d6:16:63:4a:e8:2a:b9:f1:1c"
      cert_thumbprint     = "dbfe79a32c4f323162da96c81d5a690deb5f0a18"
      cert_valid_from     = "2026-10-13"
      cert_valid_to       = "2027-10-13"

      country             = "CN"
      state               = "安徽省"
      locality            = "铜陵市"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Certum Extended Validation Code Signing 2021 CA" and
         sig.serial == "3f:53:1e:c8:80:49:2f:d6:16:63:4a:e8:2a:b9:f1:1c"
      )
}
