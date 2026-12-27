import "pe"

rule MAL_Compromised_Cert_DeviceSync_RAT_Certum_141E4A7CFA5BF8D5E32A53B50E97ECA5 {
   meta:
      description         = "Detects DeviceSync RAT with compromised cert (Certum)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-03"
      version             = "1.0"

      hash                = "af2eeb7ce75a647959d28eb4ac957faf119cbd0c464f2cdafa5802e7d9d249a8"
      malware             = "DeviceSync RAT"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Guangzhou Yaqi Technology Co., Ltd."
      cert_issuer_short   = "Certum"
      cert_issuer         = "Certum Extended Validation Code Signing 2021 CA"
      cert_serial         = "14:1e:4a:7c:fa:5b:f8:d5:e3:2a:53:b5:0e:97:ec:a5"
      cert_thumbprint     = "9b17e6d18215d97333a21396c91730db72bcf2af"
      cert_valid_from     = "2026-11-03"
      cert_valid_to       = "2027-11-03"

      country             = "CN"
      state               = "广东省"
      locality            = "广州市"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Certum Extended Validation Code Signing 2021 CA" and
         sig.serial == "14:1e:4a:7c:fa:5b:f8:d5:e3:2a:53:b5:0e:97:ec:a5"
      )
}
