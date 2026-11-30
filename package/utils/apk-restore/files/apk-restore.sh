# Sourced by sysupgrade. Saves, with the settings, the names of the packages
# added with apk: what /etc/apk/world asks for beyond the image's own world.
# Names only (no versions): the new image's feeds have the new release's
# builds. Dependencies aren't listed, so renamed libraries don't matter.
# /etc/init.d/apk-restore installs them on the new image's first boot.
# Only with sysupgrade -k (LuCI: "Include in backup a list of current
# installed packages"); without it the new image starts with its own packages.

apk_restore_names() {
	tr ' ' '\n' < "$1" | sed 's/[<>=~].*//' | grep -v '^$' | sort -u
}

apk_restore_save() {
	local list=/etc/apk-restore.list
	rm -f "$list"
	[ "${SAVE_INSTALLED_PKGS:-0}" = 1 ] || return 0
	[ -f /etc/apk/world ] && [ -f /rom/etc/apk/world ] || return 0
	apk_restore_names /rom/etc/apk/world > /tmp/apk-restore.rom
	apk_restore_names /etc/apk/world | grep -vxF -f /tmp/apk-restore.rom > "$list"
	rm -f /tmp/apk-restore.rom
	if [ -s "$list" ]; then
		echo "$list" >> "$1"
	else
		rm -f "$list"
	fi
}

sysupgrade_init_conffiles="$sysupgrade_init_conffiles apk_restore_save"
