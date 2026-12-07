import argparse
import inspect
import json
import os
import socket
import sys
import syslog

# TODO: Clean this up once we no longer need to support Python 2
if sys.version_info.major == 3:
    from http.server import HTTPServer, BaseHTTPRequestHandler
else:
    from BaseHTTPServer import HTTPServer, BaseHTTPRequestHandler

import sonic_platform

SYSLOG_IDENTIFIER = os.path.basename(__file__)

platform = sonic_platform.platform.Platform()

MAX_ERROR_MSG_LEN = 512


class HTTPServerV6(HTTPServer):
    address_family = socket.AF_INET6


def obj_serialize(obj):
    ''' JSON serializer for objects not serializable by default json library code
        We simply return a dictionary containing the object's class and module
    '''
    syslog.syslog(syslog.LOG_WARNING, 'Unserializable object: {}.{} at {}'
                  .format(obj.__module__, obj.__class__.__name__, hex(id(obj))))

    data = {
        '__class__': obj.__class__.__name__,
        '__module__': obj.__module__,
        'object_id': hex(id(obj))
    }
    return data


def exception_message(e):
    ''' Message of an exception for the "err" reply, cut to MAX_ERROR_MSG_LEN characters.
        Falls back to repr(e) when str(e) itself raises, e.g. for a non-ASCII message on Python 2.
    '''
    try:
        msg = str(e)
    except Exception:
        msg = repr(e)
    return msg[:MAX_ERROR_MSG_LEN]


class PlatformAPITestService(BaseHTTPRequestHandler):
    ''' Handles HTTP POST requests and translated them into platform API call.
    The expected URL path format is the following:
    1. /platform/<component_0>/<component_1>/.../<component_n>/<api>
       e.g. /platform/chassis/watchdog/get_remaining_time
    2. /platform/<component_0>/<component_1>/.../<component_n>/<index>/<api>
       e.g. /platform/chassis/sfp/0/get_voltage
    Client should also pass a JSON object in body which has an "args" key, which
    contains a list of arguments to be passed to API:
       e.g. to arm watchdog: {"args": [30]}, where 30 is a timeout passed to arm() API
    The response is a JSON object with "res" key that holds the result object returned by
    the API, e.g. arm() API of the watchdog may return a JSON {"res": 32} as response.
    If resolving the path or the API raises, "res" is null and the "err" key holds
    {"type": <exception class>, "msg": <message>}; otherwise "err" is null.
    This class makes several assumptions to make this as generic as possible.
    First, arguments to API and result are JSON serializable/deserializable.
    Second, to access the object by the path like in 1st example, it is assumed that
    the get_<component_1> is a method of <component_0> object.
    If the <component_n> is a list accessed by index, it is assumed that get_<component_n>
    is a method of <compoment_n-1> object which accepts "index" as parameter.
    '''

    def do_POST(self):
        if self.path.startswith('/platform/'):
            self.do_platform_api()
        else:
            return

    def do_platform_api(self):
        content_length = int(self.headers['Content-Length'])
        body = self.rfile.read(content_length)

        request = json.loads(body)

        path = list(reversed(self.path.strip('/').split('/')))
        if path.pop() != 'platform':
            raise Exception("invalid path " + self.path)

        api = path[0]
        kwargs = request.get('kwargs', {})

        # Enum arguments cannot travel as JSON, so they are sent by name
        if isinstance(kwargs.get('severity'), str):
            from sonic_platform_base.liquid_cooling_base import LeakSeverity
            kwargs['severity'] = LeakSeverity(kwargs['severity'])

        res = None
        err = None

        try:
            obj = platform
            while len(path) != 1:
                _dir = path.pop()

                signature = inspect.signature(getattr(obj, 'get_' + _dir))
                args = list(signature.parameters.keys())

                if 'index' in args:
                    _idx = int(path.pop())
                    obj = getattr(obj, 'get_' + _dir)(_idx)
                else:
                    obj = getattr(obj, 'get_' + _dir)()

            res = getattr(obj, api)(*request['args'], **kwargs)
        except NotImplementedError as e:
            syslog.syslog(syslog.LOG_WARNING, "API '{}' not implemented".format(api))
            err = {'type': 'NotImplementedError', 'msg': exception_message(e)}
        except Exception as e:
            syslog.syslog(syslog.LOG_ERR, "Error executing API '{}': {}".format(api, repr(e)))
            err = {'type': type(e).__name__, 'msg': exception_message(e)}

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({'res': res, 'err': err}, default=obj_serialize).encode('utf-8'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('-p', '--port', type=int, help='port to listen to', required=True)
    parser.add_argument('-6', '--ipv6', action='store_true', help='Set server to use IPv6', )
    args = parser.parse_args()

    syslog.openlog(SYSLOG_IDENTIFIER)

    if args.ipv6:
        httpd = HTTPServerV6(('::', args.port), PlatformAPITestService)
    else:
        httpd = HTTPServer(('', args.port), PlatformAPITestService)
    httpd.serve_forever()

    syslog.closelog()
