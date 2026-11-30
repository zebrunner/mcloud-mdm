-- the lines of the files of hmdm_init.en.sql of headwindmdm/hmdm 0.1.9 (/opt/hmdm/templates/sql), for the tests of
-- android/hmdm-entrypoint.sh: the image fetches the 4th field of the lines with the URL of h-mdm.com
INSERT INTO applicationversions (id, applicationid, version, url) VALUES
    (10045, 46, '_HMDM_VERSION_', 'https://h-mdm.com/files/hmdm-_HMDM_VERSION_-_HMDM_VARIANT_.apk'),
    (10047, 48, '1.02', 'https://h-mdm.com/files/pager-1.02.apk'),
    (10050, 51, '1.00', NULL);
