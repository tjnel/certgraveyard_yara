import "pe"

rule MAL_Compromised_Cert_Unknown_SSL_com_7BDBD59D58D8FC1893FEA7BF9C363428 {
   meta:
      description         = "Detects Unknown with compromised cert (SSL.com)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-06"
      version             = "1.0"

      hash                = "fa3b21e68034c28213f2c8168dfb969443581893c63f6ae65fec8b360313a3a8"
      malware             = "Unknown"
      malware_type        = "Unknown"
      malware_notes       = "https://rogueauthority.org/tauri-video-player-installer-shellcode-runner"

      signer              = "Brandi Liner"
      cert_issuer_short   = "SSL.com"
      cert_issuer         = "SSL.com Code Signing Intermediate CA RSA R1"
      cert_serial         = "7b:db:d5:9d:58:d8:fc:18:93:fe:a7:bf:9c:36:34:28"
      cert_thumbprint     = "0b0a8e0e1be62f62643e4cc0881c1344b4995537"
      cert_valid_from     = "2026-11-06"
      cert_valid_to       = "2027-11-06"

      country             = "US"
      state               = "Louisiana"
      locality            = "Thibodaux"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "SSL.com Code Signing Intermediate CA RSA R1" and
         sig.serial == "7b:db:d5:9d:58:d8:fc:18:93:fe:a7:bf:9c:36:34:28"
      )
}
