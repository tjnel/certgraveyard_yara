import "pe"

rule MAL_Compromised_Cert_FakeDocument_Certum_3F763301DD8DE698B7F0D2FD47FD2FFC {
   meta:
      description         = "Detects FakeDocument with compromised cert (Certum)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-05-13"
      version             = "1.0"

      hash                = "122cc631c519298f32562a50e0528b541d7105dcfb17e1c937bd74470c2d23b6"
      malware             = "FakeDocument"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "哈尔滨市松北区星痕软件开发工作室"
      cert_issuer_short   = "Certum"
      cert_issuer         = "Certum Extended Validation Code Signing 2021 CA"
      cert_serial         = "3f:76:33:01:dd:8d:e6:98:b7:f0:d2:fd:47:fd:2f:fc"
      cert_thumbprint     = "334c9e1666eabc429cfef85c9868728f5b3ad0cd"
      cert_valid_from     = "2026-05-13"
      cert_valid_to       = "2027-05-13"

      country             = "CN"
      state               = "黑龙江"
      locality            = "哈尔滨市"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Certum Extended Validation Code Signing 2021 CA" and
         sig.serial == "3f:76:33:01:dd:8d:e6:98:b7:f0:d2:fd:47:fd:2f:fc"
      )
}
