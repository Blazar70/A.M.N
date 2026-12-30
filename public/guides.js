// Remediation guides shared by Scanning and Vulnerabilities.
const GUIDES = {
  EXPOSED_RTSP: {
    icon: "📷",
    name: "Check Camera Stream Access",
    what: "A port commonly used by video streams responded. Check whether your camera requires a password for streaming.",
    steps: [
      { icon: "📱", title: "Open your camera's app", body: "Find the app that came with your camera (for example, DMSS or iDMSS for Dahua cameras). Open it on your phone or tablet." },
      { icon: "⚙️", title: "Go to Camera Settings", body: "Tap on the camera's name in the app, then look for a gear icon (⚙️) or the word 'Settings'. Then find 'Security Settings' or 'Stream Settings'." },
      { icon: "🔒", title: "Turn on password protection for the video stream", body: "Look for an option called 'RTSP Authentication' or 'Require Password for Live View'. Switch it ON." },
      { icon: "🔑", title: "Set a strong password", body: "Create a password that is at least 8 characters long — use a mix of letters, numbers, and symbols. Avoid obvious choices like 'admin', '1234', or your name." },
      { icon: "💾", title: "Save your changes and restart the camera", body: "Tap Save. The camera may restart automatically. After it comes back online, try opening the live view — it should now ask for a password." },
    ],
  },
  CAMERA_STREAM_RISK: {
    icon: "🚨",
    name: "Review Camera Stream Settings",
    what: "A possible camera streaming port responded. Check whether live view requires a password and review your camera's remote access settings.",
    steps: [
      { icon: "📱", title: "Open your camera's app", body: "Open the app that came with your camera (e.g., DMSS for Dahua cameras, or Reolink for Reolink cameras)." },
      { icon: "⚙️", title: "Open Security or Privacy Settings", body: "Tap the camera name, then look for 'Settings → Security' or 'Privacy'. Some apps put this under 'Remote Access' or 'Stream Settings'." },
      { icon: "🔒", title: "Enable stream password protection", body: "Find 'RTSP Authentication' or 'Require Password for Live View' and turn it ON. Set a strong, unique password." },
      { icon: "🛡️", title: "Check if your router is forwarding the camera port", body: "Open your home router settings (usually at 192.168.1.1 in a browser). Look for 'Port Forwarding'. If ports 554 or 8554 are being forwarded to this camera, remove those rules. Your internet provider's helpline can help if needed." },
      { icon: "☁️", title: "Review cloud and remote access settings", body: "If you see an option like 'Public Stream' or 'RTSP to Internet' — disable it." },
    ],
  },
  EXPOSED_MQTT: {
    icon: "📡",
    name: "Check MQTT Access",
    what: "Port 1883 responded. If the device runs an MQTT broker, check who can read and send messages.",
    steps: [
      { icon: "📱", title: "Open the device's app", body: "Open the app you use to control this device — for example, the Tuya Smart app or Smart Life app for smart plugs." },
      { icon: "🏠", title: "Confirm the device is on your home Wi-Fi only", body: "In the app, go to the device's settings and make sure it is connected to your home Wi-Fi network. If you see any unfamiliar network name, disconnect the device and reconnect it to your own network." },
      { icon: "🔒", title: "Secure your app account", body: "In the app settings (usually your profile icon), look for 'Security' and turn on two-step verification (also called 2FA or two-factor authentication). This protects your account if someone guesses your password." },
      { icon: "🔄", title: "Update the device firmware", body: "Still in the device settings, look for 'Firmware Update' or 'Device Update'. Install any available updates — these often include security fixes." },
      { icon: "🛡️", title: "Keep MQTT from reaching the internet", body: "Make sure your home router is not set up to forward port 1883 to this device. If you are unsure, your internet provider or router manufacturer's support line can help you check." },
    ],
  },
  EXPOSED_ONVIF: {
    icon: "🎥",
    name: "Check Camera Controls",
    what: "A possible camera management port responded. If the device uses ONVIF, check its access settings.",
    steps: [
      { icon: "🌐", title: "Open your camera's settings page in a browser", body: "On a computer or phone connected to your home network, open a web browser and type in your camera's IP address (for example: 192.0.2.10). Check your camera's manual for the address of its settings page if one is available." },
      { icon: "🔑", title: "Log in with your admin credentials", body: "Enter your camera's admin username and password. If you have never changed these, check the label on the back of the camera — or look in the manual for the default login." },
      { icon: "👤", title: "Go to ONVIF User Settings", body: "Look for a menu called 'Setup', 'Network', or 'Security'. Inside, find 'ONVIF' settings. Make sure there is a user account with a strong password, and that 'Anonymous Access' is turned OFF." },
      { icon: "🚫", title: "Disable remote management if you don't need it", body: "If you only watch the camera from inside your home (not remotely), turn off 'Remote Management', 'WAN Access', or 'Cloud Access'. This removes the ability to reach the camera from outside your home network." },
      { icon: "💾", title: "Save your changes", body: "Click Save. The camera may restart briefly. Log back in to confirm that the settings were applied." },
    ],
  },
  WEB_ADMIN_EXPOSED: {
    icon: "🌐",
    name: "Check Web Management Access",
    what: "A web port responded. If the device has an admin page, check its password and access settings.",
    steps: [
      { icon: "🌐", title: "Open the device's settings page", body: "On any device connected to your home network, open a web browser and type in the device's IP address (shown in the Network & Devices page). Check the device's manual to see whether it has a web settings page and how to reach it." },
      { icon: "🔑", title: "Log in", body: "Use the admin username and password. If you've never set one, try 'admin' for both — this is the factory default on many devices. Check the manual or the label on the device if that doesn't work." },
      { icon: "🔒", title: "Change the password immediately", body: "Once logged in, go to 'Settings → User Management' or 'Security'. Change the admin password to something long and unique — at least 12 characters with a mix of letters, numbers, and symbols." },
      { icon: "🚫", title: "Turn off remote access if you don't need it", body: "Look for an option called 'Remote Management', 'WAN Access', or 'Allow access from the internet'. Turn it OFF unless you specifically need to control this device from outside your home." },
      { icon: "💾", title: "Save and verify", body: "Save all changes. Log out completely, then log back in with your new password to confirm it works." },
    ],
  },
  LOGIN_INTERFACE_PRESENT: {
    icon: "🔐",
    name: "Review Login Settings",
    what: "A common login path responded. Check the device settings to see whether a default password is still in use.",
    steps: [
      { icon: "🖥️", title: "Open the device's login page", body: "On any device on your home network, open a web browser. In the address bar, type the device's IP address (shown in the Network & Devices page). Check the device's manual for the login address if it has a web interface." },
      { icon: "🔑", title: "Check the account settings", body: "Sign in with your own credentials and check whether the factory password was changed." },
      { icon: "🔒", title: "Change the password right away", body: "After logging in, look for 'Settings → User Management', 'Security', or 'Account'. Change the admin password to something strong — at least 12 characters, mixing letters, numbers, and symbols." },
      { icon: "📝", title: "Write the new password in a safe place", body: "Store the new password somewhere secure — a notebook in a locked drawer, or a trusted password manager app on your phone. You will need it if you ever need to change settings again." },
      { icon: "✅", title: "Log out and test", body: "Log out of the settings page. Then log back in with your new password to confirm it works." },
    ],
  },
  FIRMWARE_NOT_IDENTIFIED: {
    icon: "❓",
    name: "Device Software Version Could Not Be Read",
    what: "A.M.N could not determine what software version this device is running. Without knowing the version, it cannot check whether the device needs a security update.",
    steps: [
      { icon: "🏷️", title: "Find your device's model name", body: "Look on the back or bottom of the physical device for a label. Write down the model number and the manufacturer's name." },
      { icon: "🌐", title: "Visit the manufacturer's official website", body: "Go to the manufacturer's website (the official one — not a third-party site). Search for your model number. Look for a 'Support', 'Downloads', or 'Firmware' section." },
      { icon: "⬇️", title: "Check if there is a newer version available", body: "Compare the version number on the website with the one shown in your device's settings. If the website shows a higher version number, you need an update." },
      { icon: "📱", title: "Install the update through the app or settings page", body: "Most updates are done through the device's mobile app (look for 'Firmware Update' or 'Software Update' in settings) or through the device's web page on your browser." },
      { icon: "✅", title: "Confirm the update was applied", body: "After the update, go back to Settings and check the firmware or software version number. It should now match the latest version from the website." },
    ],
  },
  FIRMWARE_IDENTIFIED: {
    icon: "ℹ️",
    name: "Device Software Version Was Detected",
    what: "A.M.N was able to read the software version running on this device. Compare the version with the manufacturer’s recommendation.",
    steps: [
      { icon: "🔍", title: "Check this device's firmware status", body: "Go to the Network & Devices page and find this device. Look for the 'Firmware Health' label. If it says 'Current', you are good. If it says 'Outdated', continue with the steps below." },
      { icon: "📱", title: "Open the device's app or settings page", body: "Open the app that came with the device, or open the device's settings page by typing its IP address in a browser." },
      { icon: "🔄", title: "Look for a firmware or software update option", body: "In the app or settings page, look for 'Firmware Update', 'Software Update', or 'Check for Updates'. Tap or click it." },
      { icon: "⬆️", title: "Install available updates", body: "If an update is available, install it. The device may restart. This usually takes 2–5 minutes — do not turn off the device during the update." },
      { icon: "✅", title: "Run a new scan to confirm", body: "After the update, come back to A.M.N and run a new scan. Compare the detected version with the manufacturer’s recommendation. Without a baseline, the status stays unknown." },
    ],
  },
};

const DEFAULT_GUIDE = {
  icon: "⚠️",
  name: "Security Issue Found",
  what: "A.M.N detected a potential security issue on this device. Follow the steps below to review and address it.",
  steps: [
    { icon: "🔍", title: "Read the vulnerability description", body: "Look at the vulnerability description on the previous screen to understand what was found." },
    { icon: "📱", title: "Open the device's app or settings page", body: "Access the device through its official app or by typing its IP address into a browser on your home network." },
    { icon: "🔒", title: "Review the security settings", body: "Look for options related to password protection, remote access, and firmware updates. Turn off any access features you don't actively use." },
    { icon: "🔄", title: "Update the device firmware", body: "In settings, look for 'Firmware Update' or 'Software Update' and install any available updates." },
    { icon: "✅", title: "Run a new scan", body: "After making changes, return to A.M.N and run a new scan to check whether the issue has been resolved." },
  ],
};
