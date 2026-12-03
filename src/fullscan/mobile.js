"use strict";

// Phones. CampusShield runs on a computer, so it cannot list a phone's apps, files or settings, and it
// never pretends to. These are guided checks the person carries out on the phone. Every item says
// "Not checked" and the overall verdict is "unverified" until the person confirms the steps themselves.

const GUIDES = {
  android: [
    {
      key: "play-protect",
      title: "Run a Google Play Protect scan",
      reason: "Play Protect is Android's built-in app scanner. It can find harmful apps already installed.",
      steps: ["Open the Play Store.", "Tap your profile picture, then Play Protect.", "Tap Scan and review anything it flags."],
      actions: ["settings_guide"]
    },
    {
      key: "unknown-sources",
      title: "Check which apps can install other apps",
      reason: "Apps installed from outside the Play Store (APK files) are the most common source of Android malware.",
      steps: ["Open Settings, then Apps, then Special app access.", "Open Install unknown apps.", "Turn off every app you do not use to install software."],
      actions: ["settings_guide"]
    },
    {
      key: "apps-review",
      title: "Review installed apps and uninstall ones you do not recognise",
      reason: "An unused or unfamiliar app can hold permissions you never meant to give.",
      steps: ["Open Settings, then Apps.", "Sort by last used or size.", "Tap an unfamiliar app, then Uninstall."],
      actions: ["uninstall", "settings_guide"]
    },
    {
      key: "permissions",
      title: "Review sensitive permissions",
      reason: "Camera, microphone, location, SMS and accessibility access let an app watch or act for you.",
      steps: ["Open Settings, then Security and privacy, then Privacy, then Permission manager.", "Open Accessibility, SMS, Microphone and Location.", "Remove access from apps that do not need it."],
      actions: ["settings_guide"]
    },
    {
      key: "device-admin",
      title: "Check device admin and accessibility apps",
      reason: "Apps with device-admin rights can be hard to remove and are used by stalkerware and ransomware.",
      steps: ["Open Settings, then Security, then Device admin apps.", "Switch off any you do not recognise, then uninstall them."],
      actions: ["settings_guide"]
    },
    {
      key: "wifi-updates",
      title: "Check Wi-Fi security and system updates",
      reason: "Open Wi-Fi networks can be watched, and missing updates leave known holes unpatched.",
      steps: ["Open Settings, then Wi-Fi, and forget open networks you do not trust.", "Open Settings, then Software update, and install what is waiting."],
      actions: ["settings_guide"]
    }
  ],
  ios: [
    {
      key: "updates",
      title: "Install the latest iOS update",
      reason: "Updates fix security holes that are already being used against phones.",
      steps: ["Open Settings, then General, then Software Update.", "Install the update and turn on Automatic Updates."],
      actions: ["settings_guide"]
    },
    {
      key: "profiles",
      title: "Check for unknown profiles and device management",
      reason: "A configuration profile can route your traffic or install certificates without you noticing.",
      steps: ["Open Settings, then General, then VPN & Device Management.", "Remove any profile you did not install on purpose."],
      actions: ["settings_guide"]
    },
    {
      key: "privacy-report",
      title: "Review the App Privacy Report",
      reason: "iOS keeps each app in a sandbox, so CampusShield cannot read them. The App Privacy Report shows what each app accessed.",
      steps: ["Open Settings, then Privacy & Security, then App Privacy Report.", "Turn it on and review apps that use the camera, microphone, location or contacts."],
      actions: ["settings_guide"]
    },
    {
      key: "wifi",
      title: "Use Private Wi-Fi Address and avoid open networks",
      reason: "A private address stops networks from tracking your phone, and open networks can be watched.",
      steps: ["Open Settings, then Wi-Fi, then the info button next to a network.", "Turn on Private Wi-Fi Address, and choose Forget This Network for open ones."],
      actions: ["settings_guide"]
    },
    {
      key: "safari",
      title: "Keep fraudulent website warnings on",
      reason: "Safari warns about known phishing sites. You can also paste a link into CampusShield's link checker before opening it.",
      steps: ["Open Settings, then Apps, then Safari.", "Turn on Fraudulent Website Warning."],
      actions: ["settings_guide"]
    },
    {
      key: "passcode",
      title: "Use a strong passcode and Find My",
      reason: "A strong passcode protects the data on a lost phone, and Find My lets you lock or erase it.",
      steps: ["Open Settings, then Face ID & Passcode, and use a 6-digit or alphanumeric passcode.", "Open Settings, tap your name, then Find My, and turn on Find My iPhone."],
      actions: ["settings_guide"]
    }
  ]
};

function mobileFindings(deviceType) {
  return (GUIDES[deviceType] || []).map(item => ({
    category: "guided",
    checkKey: item.key,
    severity: "info",
    title: item.title,
    reason: item.reason,
    evidence: "Not checked: CampusShield cannot read this from a computer. Do this on the phone.",
    steps: item.steps,
    allowedActions: [...item.actions, "dismiss"]
  }));
}

function hasMobileGuide(deviceType) {
  return Boolean(GUIDES[deviceType]);
}

module.exports = { mobileFindings, hasMobileGuide };
