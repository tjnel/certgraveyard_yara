import "pe"

rule MAL_Compromised_Cert_Gh0stRAT_Certum_4174F4E92E351BA216166B09D6353D6C {
   meta:
      description         = "Detects Gh0stRAT with compromised cert (Certum)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-06-26"
      version             = "1.0"

      hash                = "28163427c3171b7f8111a46ec89225f5317e9247b664c29132f4b288dae05832"
      malware             = "Gh0stRAT"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "深圳市逋瞳科技有限公司"
      cert_issuer_short   = "Certum"
      cert_issuer         = "Certum Extended Validation Code Signing 2021 CA"
      cert_serial         = "41:74:f4:e9:2e:35:1b:a2:16:16:6b:09:d6:35:3d:6c"
      cert_thumbprint     = "714537feb42243fbfbce8e2f181a483d7946581d"
      cert_valid_from     = "2026-06-26"
      cert_valid_to       = "2027-06-26"

      country             = "CN"
      state               = "广东省"
      locality            = "深圳市"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Certum Extended Validation Code Signing 2021 CA" and
         sig.serial == "41:74:f4:e9:2e:35:1b:a2:16:16:6b:09:d6:35:3d:6c"
      )
}
