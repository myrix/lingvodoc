import os
import sys
from configparser import ConfigParser

import transaction

from sqlalchemy import engine_from_config

from lingvodoc.utils.creation import (edit_role,
                                      create_lexicalentry
                                      )
from lingvodoc.utils.starling_converter import create_entity

from pyramid.paster import (
    get_appsettings,
    setup_logging,
    )

from pyramid.scripts.common import parse_vars

from ..models import (
    DBSession,
    Base,
    User,
    Passhash,
    Language,
    Locale,
    Dictionary,
    DictionaryPerspective,
    Client,
    Email,
    TranslationGist,
    TranslationAtom,
    Field,
    DictionaryPerspectiveToField,
    )

import json
from sqlalchemy import create_engine
test_init = True


def usage(argv):
    cmd = os.path.basename(argv[0])
    print('usage: %s <config_uri> [var=value]\n'
          '(example: "%s development.ini")' % (cmd, cmd))
    sys.exit(1)


def create_translation(client_id, contents=list(), gist_type='Service'):
    gist = TranslationGist(client_id=client_id, type=gist_type)
    DBSession.add(gist)
    DBSession.flush()
    for content in contents:
        atom = TranslationAtom(client_id=client_id, content=content[0], locale_id=content[1], parent=gist)
        DBSession.add(atom)
        DBSession.flush()
    return gist


def find_service_translation(content, locale_id=2):
    atom = DBSession.query(TranslationAtom).join(TranslationGist)\
        .filter(TranslationAtom.content==content,
                TranslationAtom.locale_id==locale_id,
                TranslationGist.type=='Service').first()
    if atom:
        return atom.parent
    else:
        return None


def find_translation(content, locale_id=2):
    atom = DBSession.query(TranslationAtom).filter_by(content=content, locale_id=locale_id).order_by(TranslationAtom.client_id).first()
    if atom:
        return atom.parent
    else:
        return None


def data_init(manager, accounts, dbname):


    engine = create_engine(dbname)
    DBSession.configure(bind=engine)
    with manager:

        # creating base locales
        ru_locale = Locale(shortcut="ru", intl_name="Russian (Русский)")
        en_locale = Locale(shortcut="en", intl_name="English")
        fi_locale = Locale(shortcut="fi", intl_name="Finnish (Suomi)")
        fr_locale = Locale(shortcut="fr", intl_name="French (Français)")
        de_locale = Locale(shortcut="de", intl_name="German (Deutsch)")

        for locale in [ru_locale, en_locale, fi_locale, fr_locale, de_locale]:
            DBSession.add(locale)
        DBSession.flush()

        # Creating global administrator
        admin_account = DBSession.query(User).filter_by(login=accounts['administrator_login']).first()
        if admin_account:
            # print("Admin record not found, initializing")
            print("Admin record found", admin_account.id, admin_account.login)
            return
        admin_account = User(login=accounts['administrator_login'],
                             name="Администратор",
                             intl_name="System Administrator",
                             )
        pwd = Passhash(password=accounts['administrator_password'])
        email = Email(email="al@somestuff.ru")
        admin_account.password = pwd
        DBSession.add(pwd)
        DBSession.add(admin_account)
        DBSession.flush()
        client = Client(user_id=admin_account.id, is_browser_client=False)
        email.user = admin_account
        DBSession.add(email)
        DBSession.add(client)

        DBSession.flush()
        locale_id = en_locale.id

        # Initializing base locales and languages
        russian_gist = TranslationGist(client_id=client.id, type='Service')
        english_gist = TranslationGist(client_id=client.id, type='Service')
        finnish_gist = TranslationGist(client_id=client.id, type='Service')
        french_gist = TranslationGist(client_id=client.id, type='Service')
        german_gist = TranslationGist(client_id=client.id, type='Service')
        for gist in [russian_gist, english_gist, finnish_gist, french_gist, german_gist]:
            DBSession.add(gist)
        russian_atom = TranslationAtom(client_id=client.id,
                                       parent=russian_gist,
                                       locale_id=locale_id,
                                       content="Russian language")
        english_atom = TranslationAtom(client_id=client.id,
                                       parent=english_gist,
                                       locale_id=locale_id,
                                       content="English language")
        finnish_atom = TranslationAtom(client_id=client.id,
                                       parent=finnish_gist,
                                       locale_id=locale_id,
                                       content="Finnish language")
        french_atom = TranslationAtom(client_id=client.id,
                                      parent=french_gist,
                                      locale_id=locale_id,
                                      content="French language")
        german_atom = TranslationAtom(client_id=client.id,
                                      parent=german_gist,
                                      locale_id=locale_id,
                                      content="German language")
        for atom in [russian_atom, english_atom, finnish_atom, french_atom, german_atom]:
            DBSession.add(atom)
        DBSession.flush()
        #
        #
        russian_language = Language(client_id=client.id,
                                    translation_gist_client_id=russian_gist.client_id,
                                    translation_gist_object_id=russian_gist.object_id)
        english_language = Language(client_id=client.id,
                                    translation_gist_client_id=english_gist.client_id,
                                    translation_gist_object_id=english_gist.object_id)
        finnish_language = Language(client_id=client.id,
                                    translation_gist_client_id=finnish_gist.client_id,
                                    translation_gist_object_id=finnish_gist.object_id)
        french_language = Language(client_id=client.id,
                                   translation_gist_client_id=french_gist.client_id,
                                   translation_gist_object_id=french_gist.object_id)
        german_language = Language(client_id=client.id,
                                   translation_gist_client_id=german_gist.client_id,
                                   translation_gist_object_id=german_gist.object_id)
        for lang in [russian_language, english_language, finnish_language, french_language, german_language]:
            DBSession.add(lang)
        DBSession.flush()
        ru_locale.parent = russian_language
        en_locale.parent = english_language
        fi_locale.parent = finnish_language
        fr_locale.parent = french_language
        de_locale.parent = german_language
        DBSession.flush()


# Chunk 12: BaseGroup / Group / user_to_group_association tables are
# gone. The legacy `base_groups = [BaseGroup(...) × 33]` seed block + the
# per-basegroup admin/test-user Group-creation loops below it have been
# removed. Translation gists for the 33 role-name strings are still
# created (they're cosmetic — referenced by the FE for role labels).
# Permission grants are seeded directly into Keto via the
# `permissions._keto_write_tuples_safe` calls further down.
        create_gist_from_string = lambda x: create_translation(client_id=client.id,
                                                              contents=[(x, locale_id)],
                                                              gist_type='Service')
        translations = dict()
        try:
            with open(os.path.dirname(__file__) + '/translations_base.json', 'r') as json_file:
                translations = json.loads(json_file.read())
        except Exception as e:
            # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
            import traceback
            print('couldn\'t read json file with translations')
            print(e.args)
            traceback.print_exc()
            pass

        for translation_string in sorted(translations):
            gist_type = translations[translation_string]['type']
            contents = list()
            for key in translations[translation_string]:
                if key != 'type' :
                    contents.append((translations[translation_string][key], key))
            create_translation(client_id=client.id, contents=contents, gist_type=gist_type)

        # Translation gists for the 33 role-name strings (cosmetic — used
        # by the FE for role labels). Iterate the canonical name list from
        # permissions.BASEGROUP_NAMES.
        # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
        from lingvodoc.permissions import (
            BASEGROUP_NAMES,
            _keto_write_tuples_safe,
        )
        # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
        from lingvodoc import keto_client

        for role_name in BASEGROUP_NAMES.values():
            create_gist_from_string(role_name)

        # Admin Keto seeding: every (subject, action) becomes a
        # `<subject>:__all__#<action>@User:<admin_id>` wildcard tuple.
        keto_admin_tuples = [
            (subject, keto_client.ALL, action, admin_account.id)
            for (subject, action) in BASEGROUP_NAMES.keys()
        ]
        _keto_write_tuples_safe(keto_admin_tuples)
        print(f"Seeded {len(keto_admin_tuples)} admin Keto tuples (subject_override→__all__).")

        if test_init:
            try:
                test_account = User(login="Test",
                                     name="Test",
                                     intl_name="Test"
                                     )
                test_pwd = Passhash(password="12345")
                test_email = Email(email="test@test.ru")
                test_account.password = test_pwd
                DBSession.add(test_pwd)
                DBSession.add(test_account)
                DBSession.flush()
                test_client = Client(user_id=test_account.id)
                test_email.user = test_account
                DBSession.add(test_email)
                DBSession.add(test_client)
                # Test-user wildcard create-permissions seed (4 wildcards
                # equivalent to the legacy 'Can create dictionaries/languages/
                # organizations/translation strings' grants).
                # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
                from lingvodoc import keto_client
                # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
                from lingvodoc.permissions import _keto_write_tuples_safe
                test_wildcards = [
                    ('dictionary', 'create'),
                    ('language', 'create'),
                    ('organization', 'create'),
                    ('translation_string', 'create'),
                ]
                keto_test_tuples = [
                    (subject, keto_client.ALL, action, test_account.id)
                    for (subject, action) in test_wildcards
                ]
                _keto_write_tuples_safe(keto_test_tuples)
                print(f"Seeded {len(keto_test_tuples)} test-user Keto tuples.")
                DBSession.flush()
                translationatom = DBSession.query(TranslationAtom)\
                    .join(TranslationGist).\
                    filter(TranslationAtom.content == "WiP",
                           TranslationAtom.locale_id == 2,
                           TranslationGist.type == 'Service')\
                    .one()
                state_gist = translationatom.parent
                dict_name_gist = find_translation('Dictionary of Middle-Ob dialect Mansi')
                le_persp_name_gist = find_translation('Lexical Entries')
                par_persp_name_gist = find_translation('Paradigms')
                text_type_gist = find_service_translation('Text')
                sound_type_gist = find_service_translation('Sound')
                link_type_gist = find_service_translation('Link')
                image_type_gist = find_service_translation('Image')
                elan_type_gist = find_service_translation('ELAN markup')
                praat_type_gist = find_service_translation('Praat markup')
                word_gist = find_translation('Word')
                transcription_gist = find_translation('Transcription')
                sound_gist = find_translation('Sound')
                paradigm_gist = find_translation('Paradigmatic forms')
                #praat_gist = find_translation('Spectrogram')
                image_gist = find_translation('Image')
                elan_gist = find_translation('ELAN markup')
                test_dict = Dictionary(client_id=test_client.id,
                                       translation_gist_client_id=dict_name_gist.client_id,
                                       translation_gist_object_id=dict_name_gist.object_id,
                                       parent_client_id=russian_language.client_id,
                                       parent_object_id=russian_language.object_id,
                                       state_translation_gist_client_id=state_gist.client_id,
                                       state_translation_gist_object_id=state_gist.object_id)
                DBSession.add(test_dict)
                DBSession.flush()
                # Test-dict default-role grants for test_account → Keto.
                # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
                from lingvodoc.permissions import (
                    grant_default_permissions, DICTIONARY_DEFAULTS)
                grant_default_permissions(
                    [test_account],
                    subject_id=(test_dict.client_id, test_dict.object_id),
                    defaults=DICTIONARY_DEFAULTS)

                test_persp = DictionaryPerspective(client_id=test_client.id,
                                                   translation_gist_client_id=le_persp_name_gist.client_id,
                                                   translation_gist_object_id=le_persp_name_gist.object_id,
                                                   parent_client_id=test_dict.client_id,
                                                   parent_object_id=test_dict.object_id,
                                                   state_translation_gist_client_id=state_gist.client_id,
                                                   state_translation_gist_object_id=state_gist.object_id)
                DBSession.add(test_persp)
                DBSession.flush()
                # Test-persp default-role grants for test_account → Keto.
                # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
                from lingvodoc.permissions import PERSPECTIVE_DEFAULTS
                grant_default_permissions(
                    [test_account],
                    subject_id=(test_persp.client_id, test_persp.object_id),
                    defaults=PERSPECTIVE_DEFAULTS)

                test_persp_link = DictionaryPerspective(client_id=test_client.id,
                                                   translation_gist_client_id=par_persp_name_gist.client_id,
                                                   translation_gist_object_id=par_persp_name_gist.object_id,
                                                   parent_client_id=test_dict.client_id,
                                                   parent_object_id=test_dict.object_id,
                                                   state_translation_gist_client_id=state_gist.client_id,
                                                   state_translation_gist_object_id=state_gist.object_id)
                DBSession.add(test_persp_link)
                DBSession.flush()
                # Test-persp-link default-role grants for test_account → Keto.
                grant_default_permissions(
                    [test_account],
                    subject_id=(test_persp_link.client_id, test_persp_link.object_id),
                    defaults=PERSPECTIVE_DEFAULTS)

                word_field = Field(client_id=test_client.id,
                                   translation_gist_client_id=word_gist.client_id,
                                   translation_gist_object_id=word_gist.object_id,
                                   data_type_translation_gist_client_id=text_type_gist.client_id,
                                   data_type_translation_gist_object_id=text_type_gist.object_id)
                DBSession.add(word_field)

                sound_field = Field(client_id=test_client.id,
                                   translation_gist_client_id=sound_gist.client_id,
                                   translation_gist_object_id=sound_gist.object_id,
                                   data_type_translation_gist_client_id=sound_type_gist.client_id,
                                   data_type_translation_gist_object_id=sound_type_gist.object_id)
                DBSession.add(sound_field)

                transcription_field = Field(client_id=test_client.id,
                                   translation_gist_client_id=transcription_gist.client_id,
                                   translation_gist_object_id=transcription_gist.object_id,
                                   data_type_translation_gist_client_id=text_type_gist.client_id,
                                   data_type_translation_gist_object_id=text_type_gist.object_id)
                DBSession.add(transcription_field)

                paradigm_field = Field(client_id=test_client.id,
                                   translation_gist_client_id=paradigm_gist.client_id,
                                   translation_gist_object_id=paradigm_gist.object_id,
                                   data_type_translation_gist_client_id=link_type_gist.client_id,
                                   data_type_translation_gist_object_id=link_type_gist.object_id)
                DBSession.add(paradigm_field)


                image_field = Field(client_id=test_client.id,
                                   translation_gist_client_id=image_gist.client_id,
                                   translation_gist_object_id=image_gist.object_id,
                                   data_type_translation_gist_client_id=image_type_gist.client_id,
                                   data_type_translation_gist_object_id=image_type_gist.object_id)
                DBSession.add(image_field)


                elan_field = Field(client_id=test_client.id,
                                   translation_gist_client_id=elan_gist.client_id,
                                   translation_gist_object_id=elan_gist.object_id,
                                   data_type_translation_gist_client_id=elan_type_gist.client_id,
                                   data_type_translation_gist_object_id=elan_type_gist.object_id)
                DBSession.add(elan_field)

                #
                # praat_field = Field(client_id=test_client.id,
                #                    translation_gist_client_id=praat_gist.client_id,
                #                    translation_gist_object_id=praat_gist.object_id,
                #                    data_type_translation_gist_client_id=praat_type_gist.client_id,
                #                    data_type_translation_gist_object_id=praat_type_gist.object_id)
                # DBSession.add(praat_field)

                field_1 = DictionaryPerspectiveToField(client_id=test_client.id,
                                                       parent=test_persp,
                                                       field=word_field,
                                                       position=1
                                                       )
                field_2 = DictionaryPerspectiveToField(client_id=test_client.id,
                                                       parent=test_persp,
                                                       field=sound_field,
                                                       position=2
                                                       )
                field_3 = DictionaryPerspectiveToField(client_id=test_client.id,
                                                       parent=test_persp,
                                                       field=transcription_field,
                                                       upper_level=field_2,
                                                       position=3
                                                       )
                field_4 = DictionaryPerspectiveToField(client_id=test_client.id,
                                                       parent=test_persp,
                                                       field=paradigm_field,
                                                       link=test_persp_link,
                                                       position=4
                                                       )
                for field in [field_1,field_2, field_3, field_4]:
                    DBSession.add(field)

                field_1 = DictionaryPerspectiveToField(client_id=test_client.id,
                                                       parent=test_persp_link,
                                                       field=word_field,
                                                       position=1
                                                       )
                field_2 = DictionaryPerspectiveToField(client_id=test_client.id,
                                                       parent=test_persp_link,
                                                       field=transcription_field,
                                                       position=2
                                                       )
                field_3 = DictionaryPerspectiveToField(client_id=test_client.id,
                                                       parent=test_persp_link,
                                                       field=sound_field,
                                                       position=3
                                                       )
                for field in [field_1,field_2, field_3]:
                    DBSession.add(field)

                # Chunk 12: `base_groups` list was deleted with the legacy
                # seed; the role id "Can edit dictionary status" maps to
                # ('dictionary_status', 'edit') → ROLE_CATALOG['dictionary_status_edit'].
                # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
                from lingvodoc.permissions import ROLE_CATALOG
                edit_role(test_dict, test_account.id,
                          ROLE_CATALOG['dictionary_status_edit'],
                          admin_account.id, dictionary_default=True)

                lex_entry_1 = create_lexicalentry([test_client.id, None], [test_persp.client_id, test_persp.object_id],
                                                                             save_object=True)
                lex_entry_2 = create_lexicalentry([test_client.id, None], [test_persp.client_id, test_persp.object_id],
                                                                             save_object=True)
                link_lex_entry_1 = create_lexicalentry([test_client.id, None], [test_persp_link.client_id,
                                                                                test_persp_link.object_id],
                                                                            save_object=True)
                link_lex_entry_2 = create_lexicalentry([test_client.id, None], [test_persp_link.client_id,
                                                                                test_persp_link.object_id],
                                                                            save_object=True)
                lex_entity_1 = create_entity(id=[test_client.id, None], parent_id=[lex_entry_1.client_id,
                                                                                    lex_entry_1.object_id],
                                             additional_metadata=None, field_id=[word_field.client_id,
                                                                                 word_field.object_id],
                                             self_id=None, link_id=None,
                                             locale_id= locale_id, filename=None, content="lex entity 1",
                                             registry=None, request=None, save_object=False)

                lex_entity_2 = create_entity(id=[test_client.id, None], parent_id=[lex_entry_2.client_id,
                                                                                   lex_entry_2.object_id],
                                             additional_metadata=None, field_id=[word_field.client_id,
                                                                                 word_field.object_id],
                                             self_id=None, link_id=None,
                                             locale_id=locale_id, filename=None, content="lex entity 2",
                                             registry=None, request=None, save_object=False)

                link_lex_entity_1 = create_entity(id=[test_client.id, None], parent_id=[link_lex_entry_1.client_id,
                                                                                   link_lex_entry_1.object_id],
                                             additional_metadata=None, field_id=[word_field.client_id,
                                                                                 word_field.object_id],
                                             self_id=None, link_id=None,
                                             locale_id=locale_id, filename=None, content="link lex entity 1",
                                             registry=None, request=None, save_object=False)

                link_lex_entity_2 = create_entity(id=[test_client.id, None], parent_id=[link_lex_entry_2.client_id,
                                                                                   link_lex_entry_2.object_id],
                                             additional_metadata=None, field_id=[word_field.client_id,
                                                                                 word_field.object_id],
                                             self_id=None, link_id=None,
                                             locale_id=locale_id, filename=None, content="link lex entity 2",
                                             registry=None, request=None, save_object=False)

                '''
                with open(os.path.dirname(__file__)  + '/test_ids.txt', 'w', encoding='utf-8') as file:
                   file.write("Test ids: \n")
                   file.write("lex_entry 1: [%s, %s] \n" % (lex_entry_1.client_id, lex_entry_1.object_id))
                   file.write("lex_entry 2: [%s, %s] \n" % (lex_entry_2.client_id, lex_entry_2.object_id))
                   file.write("lex_link_entry 1: [%s, %s] \n" % (link_lex_entry_1.client_id, link_lex_entry_1.object_id))
                   file.write("lex_link_entry 2: [%s, %s] \n" % (link_lex_entry_2.client_id, link_lex_entry_2.object_id))
                   file.write("\n")
                   file.write("lex_entity_1: [%s, %s] \n" % (lex_entity_1.client_id, lex_entity_1.object_id))
                   file.write("lex_entity_2: [%s, %s] \n" % (lex_entity_2.client_id, lex_entity_2.object_id))
                   file.write("link_lex_entity_1: [%s, %s] \n" % (link_lex_entity_1.client_id, link_lex_entity_1.object_id))
                   file.write("link_lex_entity_2: [%s, %s] \n" % (link_lex_entity_2.client_id, link_lex_entity_2.object_id))
                   file.write("\n Field ids: \n")
                   file.write("Field: [%s, %s] \n" % (word_field.client_id, word_field.object_id))
                   file.write("\n")
                   file.write("Test_dict: [%s, %s] \n" % (test_dict.client_id, test_dict.object_id))
                   file.write("Test_persp: [%s, %s] \n" % (test_persp.client_id, test_persp.object_id))
                   file.write("Test_persp_link: [%s, %s] \n" % (test_persp_link.client_id, test_persp_link.object_id))
                   file.write("\n")
                   file.write("Word gist: [%s, %s] \n" % (word_gist.client_id, word_gist.object_id))
                   file.write("\n")
                   file.write("Test gist: [%s, %s] \n" % (dict_name_gist.client_id, dict_name_gist.object_id))
                   file.write("\n")
                   file.write("English atom: [%s, %s] \n" % (english_atom.client_id, english_atom.object_id))
                '''

            except Exception as e:
                # inline import: quick and simple to prevent potential circular dependency; can be investigated more closely and perhaps refactored in the future.
                import traceback
                print('couldn\'t create all test data')
                print(e.args)
                traceback.print_exc()
                pass




def main(argv=sys.argv):
    if len(argv) < 2:
        usage(argv)
    config_uri = argv[1]
    options = parse_vars(argv[2:])
    setup_logging(config_uri)
    settings = get_appsettings(config_uri, options=options)
    accounts = get_appsettings(config_uri, 'accounts')
    engine = engine_from_config(settings, 'sqlalchemy.')

    DBSession.configure(bind=engine)
    # Base.metadata.create_all(engine)
    # with transaction.manager:
    # alembic_ini_path = os.path.join(
    #     os.path.dirname(__file__), 'alembic.ini')
    # parser = ConfigParser()
    # parser.read(alembic_ini_path)
    # alembic_conf = dict()
    # for k, v in parser.items('alembic'):
    #     alembic_conf[k] = v
    #dbname = alembic_conf['sqlalchemy.url']
    dbname = 'postgresql+psycopg2://postgres:@/test_base_1'
    data_init(transaction.manager, accounts, dbname)
