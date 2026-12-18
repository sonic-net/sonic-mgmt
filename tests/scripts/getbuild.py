#!/usr/bin/env python3

import argparse
import base64
import json
import os
import shutil
import sys
import time

from six.moves.urllib.error import HTTPError
from six.moves.urllib.request import urlopen, urlretrieve, Request, build_opener, install_opener

_start_time = None
_last_time = None
artifact_size = 0
NOT_FOUND_BUILD_ID = -999
MAX_DOWNLOAD_TIMES = 3
BACKOFF_BASE_SECONDS = 30

# The regular VS build publishes the Secure Boot UEFI disk and its matching
# enrolled OVMF variable store next to the BIOS image. Both are saved under the
# standard local names used by the VM setup.
SECURE_BOOT_IMAGE_FILENAME = 'sonic-vs-uefi.img.gz'
SECURE_BOOT_VARS_FILENAME = 'sonic-vs-uefi_sb-vars.fd'
SECURE_BOOT_LOCAL_VARS_FILENAME = 'sonic-vs_vars.fd'


def reporthook(count, block_size, total_size):
    global _start_time, _last_time, artifact_size
    cur_time = int(time.time())
    if count == 0:
        _start_time = cur_time
        _last_time = cur_time
        return

    if cur_time == _last_time:
        return

    _last_time = cur_time

    duration = cur_time - _start_time
    progress_size = int(count * block_size)
    speed = int(progress_size / (1024 * duration))
    if total_size < 0 and artifact_size > 0:
        total_size = artifact_size
    if total_size > 0:
        percent = int(count * block_size * 100 / total_size)
        time_left = (total_size - progress_size) / speed / 1024
        sys.stdout.write("\r...%d%%, %d(%d) MB, %d KB/s, %d seconds left..." %
                         (percent, progress_size / (1024 * 1024), total_size / (1024 * 1024), speed, time_left))
    else:
        sys.stdout.write("\r...%d MB, %d KB/s, ..." %
                         (progress_size / (1024 * 1024), speed))
    sys.stdout.flush()


def validate_url_or_abort(url):
    print("Validating URL: {}".format(url))

    # Attempt to retrieve HTTP response code, retry on transient network errors.
    response_code = None
    for attempt in range(1, MAX_DOWNLOAD_TIMES + 1):
        try:
            urlfile = urlopen(url)
            response_code = urlfile.getcode()
            urlfile.close()
            break
        except IOError as e:
            print("Validate URL error (attempt {}/{}): {}".format(attempt, MAX_DOWNLOAD_TIMES, e))
            if attempt < MAX_DOWNLOAD_TIMES:
                time.sleep(BACKOFF_BASE_SECONDS * attempt)

    if not response_code:
        print("Did not receive a response from remote machine. Aborting...")
        sys.exit(1)
    else:
        # Check for a 4xx response code which indicates a nonexistent URL
        if response_code / 100 == 4:
            print("Image file not found on remote machine. Aborting...")
            sys.exit(1)


def get_download_url(buildid, artifact_name, url_prefix, access_token, token):
    """get download url"""

    artifact_req = Request("https://dev.azure.com/{}/_apis/build/builds/{}/artifacts?artifactName={}&api-version=5.0"
                           .format(url_prefix, buildid, artifact_name))

    print(f"Try to get download url from {artifact_req.full_url}")

    # Here "access_token" indeed is Azure DevOps PAT token.
    # "token" should be the actual bearer token for Azure DevOps.
    # PAT should be deprecated. below logic is to handle both cases for smooth transition from PAT to bearer token.
    if token:
        artifact_req.add_header(
            'Authorization', 'Bearer {}'.format(token)
        )
    elif access_token:
        artifact_req.add_header(
            'Authorization',
            'Basic {}'.format(base64.b64encode(access_token.encode('utf-8')).decode('utf-8'))
        )

    resp = urlopen(artifact_req)

    j = json.loads(resp.read().decode('utf-8'))

    download_url = j['resource']['downloadUrl']
    artifact_size = int(j['resource']['properties']['artifactsize'])

    return (download_url, artifact_size)


def download_artifacts(url, content_type, platform, buildid, num_asic, access_token, token, secure_boot=False):
    """find latest successful build id for a branch"""

    if content_type == 'image':
        if platform == 'vs':
            if num_asic == 6:
                filename = 'sonic-6asic-vs.img.gz'
            elif num_asic == 4:
                filename = 'sonic-4asic-vs.img.gz'
            else:
                filename = 'sonic-vs.img.gz'
        elif platform == "csonic":
            filename = "docker-sonic-vs.gz"
        elif platform == "vpp":
            filename = 'sonic-vpp.img.gz'
        elif platform == "ptf":
            filename = 'docker-ptf.gz'
        else:
            filename = "sonic-{}.bin".format(platform)

        remote_filename = SECURE_BOOT_IMAGE_FILENAME if secure_boot else filename
        url = url.replace('zip', 'file')
        url += "&subPath=%2Ftarget%2F{}".format(remote_filename)
    else:
        filename = "{}.zip".format(platform)

    if url.startswith('http://') or url.startswith('https://'):
        validate_url_or_abort(url)
        download_times = 0
        while download_times < MAX_DOWNLOAD_TIMES:
            try:
                print(('Downloading {} from build {}, url: {}'.format(filename, buildid, url)))
                download_times += 1
                opener = build_opener()
                # Here "access_token" indeed is Azure DevOps PAT token.
                # "token" should be the actual bearer token for Azure DevOps.
                # PAT should be deprecated.
                # Below logic is to handle both cases for smooth transition from PAT to bearer token.
                if token:
                    opener.addheaders = [
                        (
                            "Authorization",
                            "Bearer {}".format(token)
                         )
                    ]
                elif access_token:
                    opener = build_opener()
                    opener.addheaders = [
                        (
                            'Authorization',
                            'Basic {}'.format(base64.b64encode(access_token.encode('utf-8')).decode('utf-8'))
                        )
                    ]
                install_opener(opener)
                urlretrieve(url, filename, reporthook)
                print('\nDownload finished!')
                break
            except Exception as e:
                print(("Download error", e))
                if download_times < MAX_DOWNLOAD_TIMES:
                    print(('Download times: {}, sleep: {} seconds before retry.'.format(download_times,
                                                                                        30 * download_times)))
                    time.sleep(30 * download_times)
                    continue
                else:
                    sys.exit(1)


def download_secure_boot_firmware(url, filename, output_path, buildid, access_token, token):
    """Download required Secure Boot firmware from the selected build artifact."""

    file_url = url.replace('zip', 'file')
    file_url += "&subPath=%2Ftarget%2F{}".format(filename)
    opener = build_opener()
    if token:
        opener.addheaders = [("Authorization", "Bearer {}".format(token))]
    elif access_token:
        opener.addheaders = [
            (
                'Authorization',
                'Basic {}'.format(
                    base64.b64encode(access_token.encode('utf-8')).decode('utf-8')
                )
            )
        ]

    try:
        print("Downloading required {} from build {}".format(filename, buildid))
        with opener.open(file_url) as response, open(output_path, 'wb') as output:
            shutil.copyfileobj(response, output)
    except HTTPError as error:
        if error.code == 404:
            raise RuntimeError(
                "Secure Boot firmware {} is not present in build {}".format(filename, buildid)
            ) from error
        raise

    print("Secure Boot firmware {} downloaded".format(filename))


def find_latest_build_id(branch, result_filter="succeeded", pipeline_id=None):
    """find latest successful build id for a branch"""

    if not pipeline_id:
        # 1 is Azure.sonic-buildimage
        # 2511 is Azure.sonic-buildimage-msft.PR
        pipeline_id = 2511 if branch == "202412" else 1

    builds_url = (f"https://dev.azure.com/mssonic/build/_apis/build/builds?definitions={pipeline_id}&"
                  f"branchName=refs/heads/{branch}&resultFilter={result_filter}&statusFilter=completed&api-version=6.0")

    print(f"Try to find latest {result_filter} build for branch {branch} from {builds_url}")

    resp = urlopen(builds_url)

    j = json.loads(resp.read().decode('utf-8'))

    value = j.get('value', [])

    if len(value) > 0:
        latest_build_id = int(value[0]['id'])
    else:
        latest_build_id = NOT_FOUND_BUILD_ID

    return latest_build_id


def main():
    global artifact_size

    parser = argparse.ArgumentParser(
        description='Download artifacts from sonic azure devops.')
    parser.add_argument('--buildid', metavar='buildid',
                        type=int, help='build id')
    parser.add_argument('--branch', metavar='branch',
                        type=str, help='branch name')
    parser.add_argument('--platform', metavar='platform', type=str,
                        choices=['broadcom', 'mellanox', 'vs', 'csonic', 'vpp', 'ptf'],
                        help='platform to download')
    parser.add_argument('--content', metavar='content', type=str,
                        choices=['all', 'image'], default='image',
                        help='download content type [all|image(default)]')
    parser.add_argument('--num_asic', metavar='num_asic', type=int,
                        default=1,
                        help='Specifiy number of asics')
    parser.add_argument('--url_prefix', metavar='url_prefix',
                        type=str, default='mssonic/build', help='url prefix')
    parser.add_argument('--access_token', metavar='access_token', type=str,
                        default='', nargs='?', const='', required=False, help='access token (PAT)')
    parser.add_argument('--token', metavar='token', type=str,
                        default='', nargs='?', const='', required=False, help='bearer token')
    parser.add_argument('--build_pipeline_id', metavar='build_pipeline_id', type=int,
                        default=None, nargs='?', const=None, required=False, help='Build Pipeline ID (download image)')
    parser.add_argument('--secure-boot', action='store_true',
                        help='Download the single-ASIC VS UEFI image and required matching Secure Boot firmware')

    args = parser.parse_args()
    if args.secure_boot and (args.content != 'image' or args.platform != 'vs' or args.num_asic != 1):
        parser.error('--secure-boot requires --platform vs --content image --num_asic 1')

    if args.buildid is None:
        buildid_succ = find_latest_build_id(args.branch, "succeeded", args.build_pipeline_id)
        buildid_partial = find_latest_build_id(
            args.branch, "partiallySucceeded", args.build_pipeline_id)
        print(('Succeeded buildId:{}, PartiallySucceeded buildId {}'.format(
            buildid_succ, buildid_partial)))
        if buildid_succ == NOT_FOUND_BUILD_ID and buildid_partial == NOT_FOUND_BUILD_ID:
            raise Exception(
                "Can't find 'Succeeded' or 'partiallySucceeded' build result.")
        buildid = max(buildid_succ, buildid_partial)
    else:
        buildid = int(args.buildid)

    if args.platform in ('ptf', 'csonic'):
        artifact_name = "sonic-buildimage.vs"
    else:
        artifact_name = "sonic-buildimage.{}".format(args.platform)

    (dl_url, artifact_size) = get_download_url(buildid, artifact_name,
                                               url_prefix=args.url_prefix,
                                               access_token=args.access_token,
                                               token=args.token)

    download_artifacts(dl_url, args.content, args.platform,
                       buildid, args.num_asic, access_token=args.access_token, token=args.token,
                       secure_boot=args.secure_boot)
    if args.secure_boot:
        companion_directory = os.path.join('sonic-vm', 'images')
        companion_path = (
            os.path.join(companion_directory, SECURE_BOOT_LOCAL_VARS_FILENAME)
            if os.path.isdir(companion_directory)
            else SECURE_BOOT_LOCAL_VARS_FILENAME
        )
        download_secure_boot_firmware(
            dl_url,
            SECURE_BOOT_VARS_FILENAME,
            companion_path,
            buildid,
            access_token=args.access_token,
            token=args.token,
        )


if __name__ == '__main__':
    main()
