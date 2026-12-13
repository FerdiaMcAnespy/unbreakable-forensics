"""The window's help for connecting a phone (gui/devices.connection_help) and its waiting refresh."""
import types

from unbreakableforensics.gui import app, devices


def device(state):
    return devices.Device(serial="emulator-5580", state=state)


def test_no_device_gives_the_whole_walkthrough_with_each_maker_s_path():
    status, steps = devices.connection_help([])
    assert status.startswith("No phone is visible to adb")
    assert any("seven times" in step for step in steps) and any("USB debugging" in step for step in steps)
    assert any(step.startswith("Samsung: ") for step in steps) and any("USB driver" in step for step in steps)


def test_an_unauthorised_phone_is_told_to_accept_the_prompt():
    status, steps = devices.connection_help([device("unauthorized")])
    assert "has not accepted this PC" in status and "Revoke USB debugging authorisations" in steps[1]


def test_an_offline_phone_and_a_ready_one():
    assert devices.connection_help([device("offline")])[0].endswith("offline.")
    assert devices.connection_help([device("offline"), device("device")]) == ("A device is ready.", [])


def test_the_list_refreshes_by_itself_only_while_waiting_and_at_most_the_limit():
    scheduled = []
    fake = types.SimpleNamespace(root=types.SimpleNamespace(after=lambda ms, fn: scheduled.append(ms)),
                                 closing=False, refresh_devices=None, DEVICE_POLL_MS=4000, DEVICE_POLL_LIMIT=2)
    for _ in range(3):
        app.App._schedule_device_poll(fake, True)
    assert scheduled == [4000, 4000]
    app.App._schedule_device_poll(fake, False)
    assert fake._device_polls == 0
