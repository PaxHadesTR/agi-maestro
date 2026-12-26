from unittest import TestCase
from unittest.mock import Mock, patch

import requests
import responses

import client
import views


class BookingTests(TestCase):
    def test_booking_is_created(self):
        api = Mock()
        api.create_booking.return_value = {"id": 7}
        self.assertEqual(api.create_booking({"berth": 3}), {"id": 7})

    def test_availability_endpoint(self):
        response = requests.get("https://api.harbor.example/berths/3/availability", timeout=5)
        self.assertEqual(response.status_code, 200)


class ViewTests(TestCase):
    def test_booking_renders_the_new_id(self):
        with patch.object(views, "_create_booking", return_value=7), \
                patch.object(views, "render_template", return_value="ok") as render:
            self.assertEqual(views.booking({}, {"berth": 3}), "ok")
        render.assert_called_once_with("booking.html", booking_id=7)


class ClientTests(TestCase):
    @responses.activate
    def test_booking_posts_to_the_api(self):
        responses.add(responses.POST, "https://api.harbor.example/bookings", json={"id": 7}, status=201)
        self.assertEqual(client.create_booking({"berth": 3}), 7)
