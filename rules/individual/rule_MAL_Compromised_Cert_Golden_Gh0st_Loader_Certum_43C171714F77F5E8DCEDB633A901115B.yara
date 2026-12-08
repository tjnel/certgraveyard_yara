import "pe"

rule MAL_Compromised_Cert_Golden_Gh0st_Loader_Certum_43C171714F77F5E8DCEDB633A901115B {
   meta:
      description         = "Detects Golden Gh0st Loader with compromised cert (Certum)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-22"
      version             = "1.0"

      hash                = "97d7e30cadbc52b50b06d582fb9446ededb973796553eac771fb0ff977fc999b"
      malware             = "Golden Gh0st Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Tianjin Yidingsheng Technology Co., Ltd."
      cert_issuer_short   = "Certum"
      cert_issuer         = "Certum Extended Validation Code Signing 2021 CA"
      cert_serial         = "43:c1:71:71:4f:77:f5:e8:dc:ed:b6:33:a9:01:11:5b"
      cert_thumbprint     = "ddf160017be67e3a95f39fed9d70a8957e0b163c"
      cert_valid_from     = "2026-10-22"
      cert_valid_to       = "2027-10-22"

      country             = "CN"
      state               = "Tianjin"
      locality            = "Tianjin"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Certum Extended Validation Code Signing 2021 CA" and
         sig.serial == "43:c1:71:71:4f:77:f5:e8:dc:ed:b6:33:a9:01:11:5b"
      )
}
